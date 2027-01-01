# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for offline HoldFast cross-bundle readiness."""

import gzip
import hashlib
import json
import re
import shutil
import tempfile
from collections.abc import Callable
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.retained import HOLDFAST_FIXTURES, copy_records
from vos import (
    compiler_provenance,
    copy_envelope,
    copy_q25bb_client,
    holdfast_frontend,
    holdfast_handoff_census,
    holdfast_pin,
    holdfast_readiness,
    holdfast_stage,
)
from vos.corpus import find_root
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True
ROOT = find_root()
PRE_LENGTH_REVISION = "6b58087420739a35ba504bf8bf3f9f0f121c8961"


def _expect_readiness_error(pattern: str, fn: Callable[[], object], label: str) -> None:
    try:
        fn()
    except holdfast_readiness.ReadinessError as exc:
        ensure(
            re.search(pattern, str(exc)) is not None,
            f"{label}: expected error matching {pattern!r}, got {exc!s}",
        )
        return
    raise AssertionError(f"{label}: expected ReadinessError matching {pattern!r}")


def _copy_pin_checkout(dest_root: Path, *, historical: bool = False) -> None:
    pin = holdfast_pin.load_pin(ROOT)
    if not historical:
        pin["historical_replays"] = [
            entry for entry in pin["historical_replays"]
            if entry["kind"] == "q25ba" and entry["revision"] == pin["previous_revision"]
        ]
    # These fixtures exercise cross-bundle readiness, not supplementary route selection.
    pin.pop("route_replays", None)
    (dest_root / "tools").mkdir(parents=True, exist_ok=True)
    holdfast_pin.write_pin(dest_root, pin)
    stage = dest_root / holdfast_stage.SOURCE
    stage.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / holdfast_stage.SOURCE, stage)
    lock = dest_root / compiler_provenance.Q39_LOCK
    lock.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(compiler_provenance.q39_lock(ROOT), lock)
    (dest_root / "model" / "config").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "model" / "config" / "verifiedos.json", dest_root / "model" / "config" / "verifiedos.json")
    for doc_rel in pin["pinned_documents"]:
        dst = dest_root / doc_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / doc_rel, dst)
    entries = [pin["replays"][kind] for kind in holdfast_pin.REPLAY_KINDS] + pin["historical_replays"]
    for entry in entries:
        manifest_rel = Path(entry["path"])
        src_dir = ROOT / holdfast_pin.EVIDENCE_REL / manifest_rel.parent
        dst_dir = dest_root / holdfast_pin.EVIDENCE_REL / manifest_rel.parent
        copy_records(src_dir, dst_dir)
    # The independently fixed placement anchor is needed even when unrelated
    # historical replay bundles are elided by this fixture.
    placement = Path(holdfast_pin.EVIDENCE_REL) / holdfast_readiness._COPY_PLACEMENT_BUNDLE
    (dest_root / placement).mkdir(parents=True, exist_ok=True)
    for name in ("manifest.json", "fixed-development-join.json"):
        (dest_root / placement / name).write_bytes(read_record(ROOT / placement / name))


def _protected_report_field_types() -> None:
    cases: dict[str, dict[str, object]] = {
        "short": {"guard_memory_events": 0, "outcome": "FramingShort"},
        "overlap": {"guard_memory_events": 0, "outcome": "FramingShort"},
        "truncated": {"guard_memory_events": 0, "refusal_pc": 0x80000000},
    }
    report: dict[str, Any] = {
        "producer_revision": PRE_LENGTH_REVISION,
        "cases": cases,
    }

    def verify() -> None:
        holdfast_readiness._verify_protected_entry_cases(report, PRE_LENGTH_REVISION, "protected")

    for value in (False, 0.0, 1):
        cases["short"]["guard_memory_events"] = value
        _expect_readiness_error("guard_memory_events", verify, repr(value))
    cases["short"]["guard_memory_events"] = 0
    for pc in (False, "0x80000000", 0.0, -4, 2, 1 << 36):
        cases["truncated"]["refusal_pc"] = pc
        _expect_readiness_error("refusal_pc", verify, repr(pc))


def _refresh_manifest_member(bundle_dir: Path, member_rel: str) -> str:
    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw = (bundle_dir / member_rel).read_bytes()
    entry = manifest["files"][member_rel]
    if entry.get("encoding") == "gzip":
        entry["stored_bytes"] = len(raw)
        entry["stored_sha256"] = hashlib.sha256(raw).hexdigest()
        raw = gzip.decompress(raw)
    entry["bytes"] = len(raw)
    entry["sha256"] = hashlib.sha256(raw).hexdigest()
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return hashlib.sha256(manifest_path.read_bytes()).hexdigest()


def _recompute_pin_replay_sha(root: Path, kind: str, manifest_sha: str) -> None:
    pin = holdfast_pin.load_pin(root)
    old_sha = pin["replays"][kind]["sha256"]
    pin["replays"][kind]["sha256"] = manifest_sha
    holdfast_pin.write_pin(root, pin)
    for rel in pin["pinned_documents"]:
        p = root / rel
        text = p.read_text(encoding="utf-8")
        if old_sha in text:
            p.write_text(text.replace(old_sha, manifest_sha), encoding="utf-8")


def _write_portable_bundle(bundle_dir: Path, *, revision: str) -> None:
    (bundle_dir / "protected" / "compiler").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "packet").mkdir(parents=True, exist_ok=True)
    comp_c = b"/* packet component */\n"
    pre_i = b"/* preprocessed */\n"
    comp_s = b".text\n.globl __holdfast_packet_raw_entry\n"
    (bundle_dir / "protected" / "packet_component.c").write_bytes(comp_c)
    (bundle_dir / "protected" / "compiler" / "packet_component.i").write_bytes(pre_i)
    (bundle_dir / "protected" / "compiler" / "packet_component.s").write_bytes(comp_s)

    report = {
        "producer_revision": revision,
        "component_sha256": hashlib.sha256(comp_c).hexdigest(),
        "preprocessed_sha256": hashlib.sha256(pre_i).hexdigest(),
        "component_assembly_sha256": hashlib.sha256(comp_s).hexdigest(),
        "cases": {
            "overlap": {"guard_memory_events": 0, "outcome": "FramingShort"},
            "short": {"guard_memory_events": 0, "outcome": "FramingShort"},
            "truncated": {"guard_memory_events": 0, "refusal_pc": 2147484420},
        },
    }
    report_bytes = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (bundle_dir / "protected" / "report.json").write_bytes(report_bytes)

    qual_bytes = (json.dumps({"producer_revision": revision, "ok": True}, indent=2) + "\n").encode("utf-8")
    (bundle_dir / "packet" / "qualification.json").write_bytes(qual_bytes)

    handoff: dict[str, Any] = {
        "schema": 1,
        "scope": "holdfast-verifiedos-handoff-v1",
        "git_revision": revision,
        "artifact_accepted": False,
        "production_admission": False,
        "full_machine_refinement_closed": False,
        "deployed_claims": {
            "Q25ba": {
                "entry_descriptor_validity": False,
                "packet_functional_result": False,
                "returned_view_authority": False,
            },
            "Q25bb": {
                "copy_service_exact_image_admission": False,
                "copy_service_installed_wiring": False,
                "copy_service_target_envelopes": False,
            },
        },
        "verifiedos_tools": {
            "ccomp": {"sha256": "1" * 64},
            "simulator": {"sha256": "2" * 64},
            "profile": {"sha256": "3" * 64},
        },
        "protected_entry": {"report_sha256": hashlib.sha256(report_bytes).hexdigest()},
        "packet_replay": {"receipt_sha256": hashlib.sha256(qual_bytes).hexdigest()},
    }
    handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
    (bundle_dir / "handoff.json").write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")


def _live_pin_readiness_passes() -> None:
    scorecard = holdfast_readiness.verify_active_pin(ROOT)
    pin = holdfast_pin.load_pin(ROOT)
    ensure(scorecard["pin_ok"] is True, "pin_ok must be True")
    ensure(scorecard["cross_bundle_toolchain_consistent"] is True, "toolchain must match across bundles")
    ensure(scorecard["revision"] == pin["revision"], "scorecard revision mismatch")
    ensure(scorecard["primetime_ready"] is False, "primetime_ready must remain False")
    if holdfast_handoff_census.requires_packet_decision(pin["revision"]):
        ensure({"q25ba_pilot_review", "q25ba_conditional_checksum_decision", "q25ba_rejection_entry_memory",
                "q25at_packet_guards_in_full_c"} <= set(scorecard["ready_locally"]), "missing pilot checks")
        proof = scorecard["readiness_audits"]["packet_clight"]["decision"]
        ensure(proof["shortened_scrub_refused"] is proof["rejection_entry_memory_proved"] is True
               and proof["exit_blocks_proved"] is proof["guard_execution_proved"] is False,
               "decision proof stops before the rejection block executes")
    if holdfast_handoff_census.requires_packet_instance(pin["revision"]):
        audits = scorecard["readiness_audits"]
        history = audits["protected_history"]
        instance = audits["packet_clight"]["instance"]
        coverage = audits["packet_clight"]["operation_coverage"]
        ensure(instance["discharged"] == coverage["assumed"] and instance["rows_sha256"] == coverage["rows_sha256"]
               and instance["machine_effects_proved"] is history["deployed_claims_closed"] is False,
               "specialized operation evidence must cover every row and leave deployment open")
        ensure(history["axioms"] == [] and history["retired"] > 0 and history["peak_stack_bytes"] > 0,
               "expected kernel-checked protected histories with traced calls")
        if holdfast_handoff_census.requires_packet_execution(pin["revision"]):
            ensure({"q25ba_linked_packet_execution", "q25ba_native_parser_runtime"} <= set(scorecard["ready_locally"]),
                   "missing linked execution or native parser check")
            ensure(history["peak_stack_bytes"] < history["observed_peak_frame_bytes"] <= history["frame_bound_bytes"],
                   "linked frame must cover caller and validator")
        if holdfast_handoff_census.requires_packet_sentry(pin["revision"]):
            ensure({"q25ba_sentry_guard_replay", "q25ba_packet_input_closure", "q25bx_reader_close_authority"}
                   <= set(scorecard["ready_locally"]), "missing sentry, assembler or reader checks")
        if holdfast_handoff_census.requires_packet_handoff(pin["revision"]):
            ensure("q25ba_callback_handoff" in scorecard["ready_locally"], "missing callback handoff")
        if holdfast_handoff_census.requires_packet_schedule(pin["revision"]):
            ensure({"q25ba_callback_schedule", "q25at_successive_packets"} <= set(scorecard["ready_locally"]),
                   "missing schedule or successive packet checks")
        if holdfast_handoff_census.requires_packet_verdict(pin["revision"]):
            ensure({"q25ba_physical_stack", "q25ba_protected_verdicts"} <= set(scorecard["ready_locally"]),
                   "missing physical stack or protected verdict checks")
        if holdfast_handoff_census.requires_packet_owner(pin["revision"]):
            ensure({"q25ba_packed_packet_ownership", "indexed_staging_source_ranges"}
                   <= set(scorecard["ready_locally"]), "missing packed packet ownership or staging source ranges")
            _staging_index(pin)
            ensure(audits["development_clients"]["staging"]["surface"] == {"bindings": 2, "controls": 5},
                   "staging source ranges do not cover both loops and all controls")
        if holdfast_handoff_census.requires_packet_storage(pin["revision"]):
            branches = audits["Q25ap_entry_audit"]["guard_branches"]
            ensure({"q25ba_guard_branches", "q25ba_packet_storage"} <= set(scorecard["ready_locally"])
                   and branches["retired"] > branches["branches"] > 0
                   and branches["theorems"] == 4 + 2 * branches["branches"], "missing protected branch evidence")
        if holdfast_handoff_census.requires_packet_roundtrip(pin["revision"]):
            ensure({"q25ba_caller_roundtrip", "q25ba_external_assembler_inputs"}
                   <= set(scorecard["ready_locally"]), "missing caller or external assembler checks")
            guard = history["guard_replay"]
            ensure(guard["calls"] == history["cases"] and guard["refusals"] > 0
                   and 0 < guard["peak_steps"] <= guard["step_bound"], "guard replay coverage")
            pools = audits["development_clients"]["pools"]["histories"]
            ensure(pools["ElasticStaleClose"]["refusal"] == "ErrStaleGeneration"
                   and pools["ElasticSecondDrain"]["refusal"] is None, "reader lifetime checks")
            if holdfast_handoff_census.requires_packet_verdict(pin["revision"]):
                ensure(pools["ElasticSameHolderWrite"]["refusal"] == "ErrNotQuiescent"
                       and pools["ElasticSameHolderReclaim"]["refusal"] == "ErrNotQuiescent"
                       and pools["ElasticSameHolderDrained"]["refusal"] is None, "independent same-holder loans")
    copy_replay = scorecard["copy_service_target_replay"]
    comparison_path = ROOT / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25bb"]["path"]).parent / "comparison.json"
    comparison = json.loads(read_record(comparison_path))
    expected_artifact = (comparison["reused_from"]["revision"] if comparison.get("replay_mode") == "reused"
                         else pin["revision"])
    ensure(copy_replay["artifact_revision"] == expected_artifact, "copy replay revision differs")
    ensure(copy_replay["public_operation_entries"] == len(copy_envelope.PUBLIC_ENTRIES)
           and copy_replay["target_controls"] == len(copy_q25bb_client.NEGATIVE_CONTROL_SPECS)
           and copy_replay["native_exit_comparisons"] == len(copy_q25bb_client.PARITY_CASE_MAP),
           "copy replay does not enumerate the checked target and parity observations")
    ensure(all(copy_replay[key] is False for key in (
        "target_replayed", "proof_replayed", "production_admission", "trial_acceptance",
    )), "offline copy replay cannot claim native execution or installed admission")
    placement = copy_replay["fixed_development_join"]
    ensure(placement["service_rx_bytes"] == comparison["fixed_development_join"]["service_rx_bytes"]
           and placement["public_abi_offsets"] == comparison["fixed_development_join"]["public_abi_offsets"]
           and all(placement[key] is False for key in ("elf_replayed", "authenticated_handoff", "production_admission")),
           "offline placement comparison must identify the development join without claiming execution or installation")
    ensure(
        scorecard["pending_verifiedos_hosted_ci"] == ["Q35o", "Q35q", "Q35n", "Q39", "Q43"],
        "pending hosted CI must match the open emitter, support, compiler, and reuse checks",
    )
    ensure(
        scorecard["pending_verifiedos_producers"] == ["Q35p", "Q35b", "Q2b", "Q35k", "Q35l", "Q35d", "M7.1"],
        "pending producers must include machine logic, the two contracts and installation",
    )
    ensure({"Q25as", "Q25at"} <= set(scorecard["pending_holdfast_producers"]),
           "abstract caller and syntax checks leave concrete correspondence open")
    if "providers" in copy_replay:
        providers = copy_replay["providers"]
        ensure(set(providers["provider_lock_sha256"]) == {"original", "reordered"}
               and providers["linked_calls_per_provider"] > 0
               and providers["images_replayed"] is providers["production_admission"] is False,
               "both provider locks must be bound without granting installation")
        ensure({"M7.1", "Q25as", "Q25at"} <= scorecard["blocking_dependencies"].keys(),
               "both clients' deployment dependencies must be reported")
    for suite, suite_claims in scorecard["deployed_claims"].items():
        for name, value in suite_claims.items():
            ensure(value is False, f"{suite}.{name} must remain False")


def _development_client_bindings() -> None:
    bundle = HOLDFAST_FIXTURES / "q25ba-5a30781-20261221"
    receipt = read_record(bundle / "stage-lowering.json")
    clients = json.loads(read_record(bundle / "development-clients.json"))

    def verify(record: dict[str, Any], lowering: bytes = receipt, root: Path = ROOT) -> dict[str, Any]:
        return holdfast_readiness.verify_development_clients(
            root, holdfast_handoff_census.COVERAGE_REVISION, lowering, json.dumps(record).encode(),
        )

    checked = verify(clients)
    ensure(checked["staging"]["production_admission"] is checked["pools"]["production_admission"] is False,
           "client comparison cannot admit code")
    ensure(checked["pools"]["proof_replayed"] is False, "offline report check claims to replay Rocq")
    for key, value in (("revision", "f" * 40), ("pool_specs", clients["pool_specs"][::-1])):
        _expect_readiness_error("client inputs differ", lambda k=key, v=value: verify(clients | {k: v}), key)
    denied = deepcopy(clients)
    denied["pool_reports"][0]["rocq_verified"] = False
    _expect_readiness_error("bounded pool report", lambda: verify(denied), "missing pool proof")
    logs = clients["stage_transcripts_sha256"]
    duplicate = logs | {"trace": logs["repeat_read"]}
    _expect_readiness_error("staging observations", lambda: verify(clients | {"stage_transcripts_sha256": duplicate}),
                            "extra staging read")
    _expect_readiness_error("lowering receipt", lambda: verify(clients, receipt + b" "), "replaced lowering")
    with tempfile.TemporaryDirectory() as temp:
        other = Path(temp) / holdfast_stage.SOURCE
        other.parent.mkdir(parents=True)
        other.write_bytes((ROOT / holdfast_stage.SOURCE).read_bytes() + b"\n")
        _expect_readiness_error("staging source", lambda: verify(clients, root=Path(temp)), "changed staging source")


def _staging_index(pin: dict[str, Any]) -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    active = (evidence / pin["replays"]["q25ba"]["path"]).parent
    bundle, revision = holdfast_readiness._resolve_artifact_bundle(
        evidence, active, json.loads(read_record(active / "comparison.json")), "q25ba", pin["revision"],
    )
    clients = json.loads(read_record(bundle / "development-clients.json"))
    receipt = read_record(bundle / "stage-lowering.json")

    def verify(record: dict[str, Any]) -> dict[str, Any]:
        return holdfast_readiness.verify_development_clients(
            ROOT, revision, receipt, json.dumps(record).encode(),
        )

    ensure(verify(clients)["staging"]["surface"] == {"bindings": 2, "controls": 5}, "native staging index")
    missing = dict(clients)
    del missing["stage_index"]
    _expect_readiness_error("client inputs differ", lambda: verify(missing), "missing staging index")
    for label, diagnostic in (
        ("source", "index or source"), ("parser", "native parser inputs"), ("loop", "surface types"),
        ("index", "surface types"), ("condition", "surface controls"), ("exit", "surface controls"),
    ):
        changed = deepcopy(clients)
        surface = changed["stage_index"]
        if label == "source":
            surface["source_sha256"] = "0" * 64
        elif label == "parser":
            surface["native"]["type_source_sha256"] = holdfast_handoff_census.STORAGE_SOURCES[
                "tools/toolchain/parser/Types.hf"
            ]
        elif label == "loop":
            surface["types"][-3]["kind"] = "iteration_move"
        elif label == "index":
            surface["types"][-1]["parent"] = surface["types"][-5]["parent"]
        elif label == "condition":
            surface["controls"][0]["operand"][0] += 1
        else:
            surface["controls"].pop(-2)
        _expect_readiness_error(diagnostic, lambda record=changed: verify(record), label)


def _refuses_tampered_handoff_manifest_digest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        q25ba_dir = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
        gz_path = q25ba_dir / "verifiedos-handoff.json.gz"
        handoff = json.loads(gzip.decompress(gz_path.read_bytes()).decode("utf-8"))
        handoff["manifest_sha256"] = "0" * 64
        gz_path.write_bytes(gzip.compress(json.dumps(handoff).encode("utf-8")))
        _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba_dir, "verifiedos-handoff.json.gz"))
        _expect_readiness_error(
            "manifest_sha256 mismatch",
            lambda: holdfast_readiness.verify_active_pin(root),
            "tampered handoff manifest digest",
        )


def _refuses_incomplete_pilot_review() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        directory = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
        path = directory / "pilot-review.json"
        review = json.loads(path.read_bytes())
        review["changed_sources"].popitem()
        path.write_bytes(json.dumps(review).encode())
        _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(directory, path.name))
        _expect_readiness_error("pilot review index", lambda: holdfast_readiness.verify_active_pin(root),
                                "a rehashed review cannot hide a changed source")


def _refuses_cross_bundle_compiler_mismatch() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        q25bb_dir = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25bb"]["path"]).parent
        fp_path = q25bb_dir / "adapter-footprint.json"
        fp = json.loads(fp_path.read_text(encoding="utf-8"))
        fp["compiler_sha256"] = "f" * 64
        fp_path.write_text(json.dumps(fp, indent=2) + "\n", encoding="utf-8")
        _recompute_pin_replay_sha(root, "q25bb", _refresh_manifest_member(q25bb_dir, "adapter-footprint.json"))
        _expect_readiness_error(
            "adapter-footprint.json compiler_sha256",
            lambda: holdfast_readiness.verify_active_pin(root),
            "cross-bundle compiler mismatch",
        )


def _refuses_rehashed_copy_target_evidence() -> None:
    for mutation, diagnostic in (
        ("missing_member", "q25bb manifest member envelope.json"),
        ("envelope", "disagrees with per-call evidence"),
        ("parity", "native/target exit mismatch"),
        ("caller", "target/qualification caller differs from handoff"),
        ("adapter", "purecap footprint baseline differs from the qualified adapter"),
        ("extra_read", "baseline caller accesses differ at stale-submit"),
        ("wrong_width", "baseline caller accesses differ at accepted-take"),
        ("missed_overread", "read-source-extent caller accesses differ at accepted-submit"),
        ("stale_summary", "previous-adapter totals or differences disagree"),
        ("missing_control", "harness or variant inventory differs"),
        ("qualification", "revised adapter qualification or compilation binding differs"),
        ("reviewed_change", "reviewed adapter adapter_sha256 differs from current qualification"),
        ("placement_extent", "fixed development join extent or RX digest differs"),
        ("placement_digest", "fixed development join extent or RX digest differs"),
        ("placement_offset", "fixed development join ABI offset or entry PC differs"),
        ("placement_omission", "fixed development join public ABI inventory differs"),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "FreeHold"
            _copy_pin_checkout(root)
            pin = holdfast_pin.load_pin(root)
            bundle = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25bb"]["path"]).parent

            def read(name: str, bundle: Path = bundle) -> dict[str, Any]:
                return json.loads((bundle / name).read_bytes())

            def rewrite(name: str, doc: dict[str, Any], bundle: Path = bundle, root: Path = root) -> str:
                raw = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8") + b"\n"
                (bundle / name).write_bytes(raw)
                manifest_sha = _refresh_manifest_member(bundle, name)
                _recompute_pin_replay_sha(root, "q25bb", manifest_sha)
                return hashlib.sha256(raw).hexdigest()

            if mutation == "missing_member":
                manifest = read("manifest.json")
                del manifest["files"]["envelope.json"]
                raw = json.dumps(manifest, sort_keys=True).encode("utf-8")
                (bundle / "manifest.json").write_bytes(raw)
                _recompute_pin_replay_sha(root, "q25bb", hashlib.sha256(raw).hexdigest())
            elif mutation == "envelope":
                envelope = read("envelope.json")
                reading = envelope["operations"]["vos_copy_submit"]["retired_instructions"]
                reading["max"] += 1
                report = read("report.json")
                report["envelope_sha256"] = rewrite("envelope.json", envelope)
                rewrite("report.json", report)
            elif mutation in {"parity", "caller"}:
                parity = read("native-parity.json")
                report = read("report.json")
                if mutation == "parity":
                    next(iter(parity["parity_checks"].values()))["native_exit"] = 123
                else:
                    # Keep the native/target report hashes mutually consistent;
                    # only their committed HoldFast caller identity disagrees.
                    parity["native_report"]["inputs_sha256"][Path(copy_q25bb_client.HOLDFAST_CLIENT_C).name] = "0" * 64
                    report["holdfast_client_c_sha256"] = "0" * 64
                report["native_parity_sha256"] = rewrite("native-parity.json", parity)
                rewrite("report.json", report)
            elif mutation in {"adapter", "extra_read", "wrong_width", "missed_overread", "stale_summary", "missing_control"}:
                footprint = read("adapter-footprint.json")
                observations = footprint["observations"]
                baseline = observations["baseline"]
                if mutation == "adapter":
                    baseline["adapter_sha256"] = "0" * 64
                elif mutation == "extra_read":
                    baseline["operations"][1]["caller_arena_accesses"].append(["R", 0, 1])
                elif mutation == "wrong_width":
                    baseline["operations"][-1]["caller_arena_accesses"][0][2] = True
                elif mutation == "missed_overread":
                    observations["read-source-extent"]["operations"][4]["caller_arena_accesses"].pop()
                elif mutation == "stale_summary":
                    observations["previous-adapter"]["caller_footprint_differences"] = []
                else:
                    del observations["read-source-extent"]
                comparison = read("comparison.json")
                comparison["holdfast_local_qualification"]["purecap_footprint"]["receipt_sha256"] = rewrite(
                    "adapter-footprint.json", footprint,
                )
                rewrite("comparison.json", comparison)
            elif mutation == "qualification":
                qualification = read("holdfast-qualification.json")
                qualification["revised_adapter_target_replay"]["assembly_sha256"] = "0" * 64
                comparison = read("comparison.json")
                comparison["holdfast_local_qualification"]["receipt_sha256"] = rewrite(
                    "holdfast-qualification.json", qualification,
                )
                rewrite("comparison.json", comparison)
            elif mutation.startswith("placement_"):
                comparison = read("comparison.json")
                join = comparison["fixed_development_join"]
                if mutation == "placement_extent":
                    join["service_rx_bytes"] += 4
                elif mutation == "placement_digest":
                    join["service_rx_sha256"] = "0" * 64
                elif mutation == "placement_offset":
                    join["public_abi_offsets"]["vos_copy_submit"] += 4
                else:
                    del join["public_abi_offsets"]["vos_copy_notify"]
                rewrite("comparison.json", comparison)
                holdfast_pin.sync_documents(root, holdfast_pin.load_pin(root))
            else:
                comparison = read("comparison.json")
                # exercise the reviewed-transition field even on a subsequent,
                # unchanged full replay that no longer carries the change record
                if "reviewed_adapter_changes" not in comparison["holdfast_local_qualification"]:
                    # Use the recorded adapter identity as the positive record,
                    # then substitute its current reading.
                    qualification = read("holdfast-qualification.json")
                    client = qualification["frozen_c_client"]
                    cc = client["compcert"]
                    lowered = qualification["source_example"]["lowered_receipt"]
                    values = {"adapter_sha256": client["adapter_sha256"],
                              **{name: cc[name] for name in (
                                  "assembly_sha256", "assembly_line_count",
                                  "footprint_assembly_sha256", "footprint_assembly_line_count",
                              )},
                              **{name: lowered[name] for name in ("lowered_c_sha256", "source_map_sha256")},
                              "lowered_c_bytes": qualification["measurements"]["lowered_c_bytes"]}
                    comparison["holdfast_local_qualification"]["reviewed_adapter_changes"] = {
                        name: {"current": value, "previous": value} for name, value in values.items()
                    }
                comparison["holdfast_local_qualification"]["reviewed_adapter_changes"]["adapter_sha256"]["current"] = "0" * 64
                rewrite("comparison.json", comparison)
                # Regenerate the summary after introducing the transition field
                # so the mutation reaches the independent semantic reader.
                holdfast_pin.sync_documents(root, holdfast_pin.load_pin(root))
            _expect_readiness_error(diagnostic, lambda root=root: holdfast_readiness.verify_active_pin(root), mutation)


def _copy_fixed_development_join_refusals() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    bundle = evidence / Path(pin["replays"]["q25bb"]["path"]).parent
    comparison = json.loads(read_record(bundle / "comparison.json"))
    if comparison.get("replay_mode") == "reused":
        bundle = evidence / Path(comparison["reused_from"]["path"]).parent
        comparison = json.loads(read_record(bundle / "comparison.json"))
    report = json.loads(read_record(bundle / "report.json"))
    envelope = json.loads(read_record(bundle / "envelope.json"))
    verify = holdfast_readiness._verify_copy_fixed_development_join
    ensure(verify(ROOT, report, envelope, comparison)["elf_replayed"] is False,
           "placement reading is not ELF execution")
    for diagnostic, mutate in (
        ("member geometry differs", lambda doc: doc["static_footprint"]["members"]["compiled C"].update(start="0x8000009c")),
        ("member geometry differs", lambda doc: doc["static_footprint"]["members"]["src/atomic_target.s"].update(end_exclusive="0x80001578")),
        ("ABI offset or entry PC differs", lambda doc: doc["operations"]["vos_copy_take"].update(entry_pc="0x80001440")),
        ("invalid target address", lambda doc: doc["operations"]["vos_copy_take"].update(entry_pc=123)),
        ("candidate ELF digest differs", lambda doc: doc.update(elf_sha256="f" * 64)),
    ):
        bad = deepcopy(envelope)
        mutate(bad)
        _expect_readiness_error(diagnostic, lambda candidate=bad: verify(ROOT, report, candidate, comparison), diagnostic)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        rel = Path(holdfast_pin.EVIDENCE_REL) / holdfast_readiness._COPY_PLACEMENT_BUNDLE
        directory = root / rel
        directory.mkdir(parents=True)
        member_name = "fixed-development-join.json"
        for name in ("manifest.json", member_name):
            (directory / name).write_bytes(read_record(ROOT / rel / name))
        verify(root, report, envelope, comparison)
        member = directory / member_name
        prior = json.loads(member.read_bytes())
        prior["copy_rx_sha256"] = "0" * 64
        # Keep the size equal, then rehash the historical member and manifest.
        original = member.read_bytes()
        member.write_bytes(original.replace(comparison["fixed_development_join"]["service_rx_sha256"].encode(),
                                            prior["copy_rx_sha256"].encode()))
        _expect_readiness_error("fixed-development-join.json SHA-256 mismatch", lambda: verify(root, report, envelope, comparison),
                                "changed historical placement member")
        _refresh_manifest_member(directory, member_name)
        _expect_readiness_error("manifest.json SHA-256 mismatch", lambda: verify(root, report, envelope, comparison),
                                "rehashed historical placement manifest")


def _refuses_live_profile_drift() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        cfg = root / "model" / "config" / "verifiedos.json"
        cfg.write_bytes(cfg.read_bytes() + b"\n// drifted\n")
        _expect_readiness_error(
            "live model/config/verifiedos.json",
            lambda: holdfast_readiness.verify_active_pin(root),
            "live profile drift",
        )


def _refuses_premature_deployed_claim_or_acceptance() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        q25ba_dir = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
        gz_path = q25ba_dir / "verifiedos-handoff.json.gz"
        handoff = json.loads(gzip.decompress(gz_path.read_bytes()).decode("utf-8"))
        handoff["artifact_accepted"] = True
        handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
        gz_path.write_bytes(gzip.compress(json.dumps(handoff).encode("utf-8")))
        _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba_dir, "verifiedos-handoff.json.gz"))
        _expect_readiness_error(
            "premature acceptance",
            lambda: holdfast_readiness.verify_active_pin(root),
            "premature artifact_accepted",
        )

        handoff["artifact_accepted"] = False
        handoff["deployed_claims"]["Q25ba"]["entry_descriptor_validity"] = True
        handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
        gz_path.write_bytes(gzip.compress(json.dumps(handoff).encode("utf-8")))
        _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba_dir, "verifiedos-handoff.json.gz"))
        _expect_readiness_error(
            "premature claim",
            lambda: holdfast_readiness.verify_active_pin(root),
            "premature deployed claim",
        )


def _portable_bundle_positive_and_tamper_refusals() -> None:
    rev = PRE_LENGTH_REVISION
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / "portable"
        _write_portable_bundle(bundle, revision=rev)
        verdict = holdfast_readiness.verify_portable_bundle(bundle, expected_revision=rev)
        ensure(verdict["ok"] is True, "portable verdict must be ok")
        ensure(verdict["primetime_ready"] is False, "portable primetime_ready must be False")
        identities = verdict["packet_identities"]
        holdfast_readiness.verify_portable_bundle(bundle, expected_revision=rev, expected_identities=identities)
        for group, key in (("target_tools", "ccomp"), ("target_tools", "profile"),
                           ("target_tools", "simulator"), ("component", "component_sha256")):
            other = json.loads(json.dumps(identities))
            other[group][key] = "e" * 64
            _expect_readiness_error(
                "differ from the active Q25ba replay",
                lambda expected=other: holdfast_readiness.verify_portable_bundle(bundle, expected_identities=expected),
                f"portable {key} borrowed from another replay",
            )

        for target, message in (
            (bundle / "protected" / "compiler" / "packet_component.s", "packet_component.s SHA-256 mismatch"),
            (bundle / "protected" / "report.json", "report.json SHA-256 mismatch"),
            (bundle / "packet" / "qualification.json", "qualification.json SHA-256 mismatch"),
        ):
            bad = Path(tmp) / f"bad-{target.name}"
            shutil.copytree(bundle, bad)
            rel = target.relative_to(bundle)
            (bad / rel).write_bytes((bad / rel).read_bytes() + b" ")
            _expect_readiness_error(
                message,
                lambda b=bad: holdfast_readiness.verify_portable_bundle(b, expected_revision=rev),
                f"tampered {rel}",
            )

        bad_handoff_dir = Path(tmp) / "bad-handoff"
        shutil.copytree(bundle, bad_handoff_dir)
        tampered = json.loads((bad_handoff_dir / "handoff.json").read_text(encoding="utf-8"))
        tampered["manifest_sha256"] = "0" * 64
        (bad_handoff_dir / "handoff.json").write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        _expect_readiness_error(
            "manifest_sha256 mismatch",
            lambda b=bad_handoff_dir: holdfast_readiness.verify_portable_bundle(b, expected_revision=rev),
            "tampered handoff.json",
        )


def _reused_q25ba_q25bb_bundles_follow_reused_from() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        orig_rev = pin["revision"]
        active_rev = "e" * 40
        ev_root = root / holdfast_pin.EVIDENCE_REL

        def _make_reused(kind: str, rev_key: str, extra: dict[str, Any]) -> tuple[str, str]:
            orig_entry = pin["replays"][kind]
            orig_dir = ev_root / Path(orig_entry["path"]).parent
            orig_comp = json.loads((orig_dir / "comparison.json").read_text(encoding="utf-8"))
            reused_dir = ev_root / f"holdfast-{kind}-reused-test"
            reused_dir.mkdir(parents=True, exist_ok=True)
            comp = {
                **orig_comp,
                rev_key: active_rev,
                "replay_mode": "reused",
                "reused_from": {
                    "revision": orig_rev,
                    "path": orig_entry["path"],
                    "sha256": orig_entry["sha256"],
                },
                **extra,
            }
            comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (reused_dir / "comparison.json").write_bytes(comp_bytes)
            manifest = {
                "schema": "verifiedos-reused-bundle/1",
                "files": {
                    "comparison.json": {
                        "path": "comparison.json",
                        "bytes": len(comp_bytes),
                        "sha256": hashlib.sha256(comp_bytes).hexdigest(),
                    }
                },
            }
            manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (reused_dir / "manifest.json").write_bytes(manifest_bytes)
            return (
                f"{reused_dir.name}/manifest.json",
                hashlib.sha256(manifest_bytes).hexdigest(),
            )

        q25ba_path, q25ba_sha = _make_reused("q25ba", "producer_revision", {"ok": True})
        q25bb_path, q25bb_sha = _make_reused(
            "q25bb",
            "holdfast_revision",
            {
                "artifact_accepted": False,
                "production_admission": False,
                "full_machine_refinement_closed": False,
            },
        )
        pin["replays"]["q25ba"] = {"path": q25ba_path, "sha256": q25ba_sha}
        pin["replays"]["q25bb"] = {"path": q25bb_path, "sha256": q25bb_sha}
        q35_dir = ev_root / Path(pin["replays"]["q35"]["path"]).parent
        q35_report = json.loads((q35_dir / "report.json").read_bytes())
        q35_report["holdfast"]["revision"] = active_rev
        (q35_dir / "report.json").write_bytes(json.dumps(q35_report).encode("utf-8"))
        pin["replays"]["q35"]["sha256"] = _refresh_manifest_member(q35_dir, "report.json")
        pin["previous_revision"] = orig_rev
        pin["revision"] = active_rev
        holdfast_pin.write_pin(root, pin)
        holdfast_pin.sync_documents(root, pin)

        historical_returns = holdfast_readiness._PRE_RETURN_SYNTAX_REVISIONS
        historical_helpers = holdfast_readiness._PRE_HELPER_SYNTAX_REVISIONS
        historical_bodies = holdfast_readiness._PRE_BODY_SYNTAX_REVISIONS
        historical_contracts = holdfast_readiness._PRE_CONTRACT_REVISIONS
        # A synthetic later pin cannot carry a pre-return proof. Before
        # exercising generic reuse, also check that this exact stale replay
        # refuses. A synthetic same-coverage historical revision is needed
        # only when the real fixture predates the return parser.
        if orig_rev in historical_returns:
            _expect_readiness_error(
                "active pin requires a replay with the authored return proof",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale return proof",
            )
            historical_returns = historical_returns | {active_rev}
        with patch.object(holdfast_readiness, "_PRE_RETURN_SYNTAX_REVISIONS", historical_returns):
            if orig_rev in historical_helpers:
                _expect_readiness_error(
                    "active pin requires a replay with the authored helper proof",
                    lambda: holdfast_readiness.verify_active_pin(root), "reused stale helper proof",
                )
                historical_helpers = historical_helpers | {active_rev}
        with (
            patch.object(holdfast_readiness, "_PRE_RETURN_SYNTAX_REVISIONS", historical_returns),
            patch.object(holdfast_readiness, "_PRE_HELPER_SYNTAX_REVISIONS", historical_helpers),
        ):
            if orig_rev in historical_bodies:
                _expect_readiness_error(
                    "active pin requires a replay with the complete validator body and declaration proof",
                    lambda: holdfast_readiness.verify_active_pin(root), "reused stale body proof",
                )
                historical_bodies = historical_bodies | {active_rev}
        if orig_rev in historical_contracts and orig_rev not in historical_bodies:
            _expect_readiness_error(
                "active pin requires a replay with the packet contract proof",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet contracts",
            )
        if orig_rev in historical_contracts:
            historical_contracts = historical_contracts | {active_rev}
        file_required = holdfast_handoff_census.requires_packet_file
        reconstruction_required = holdfast_handoff_census.requires_packet_reconstruction
        if orig_rev == holdfast_handoff_census.CONTRACT_REVISION:
            _expect_readiness_error(
                "active pin requires the complete packet file",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet file proof",
            )
        if orig_rev == holdfast_handoff_census.REVIEWED_REVISION:
            _expect_readiness_error(
                "active pin requires packet reconstruction",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet reconstruction",
            )
        clight_required = holdfast_handoff_census.requires_clight
        representation_required = holdfast_handoff_census.requires_representation
        read_required = holdfast_handoff_census.requires_packet_read
        loop_required = holdfast_handoff_census.requires_packet_loop
        decision_required = holdfast_handoff_census.requires_packet_decision
        header_required = holdfast_handoff_census.requires_packet_header
        rejection_required = holdfast_handoff_census.requires_rejections
        coverage_required = holdfast_handoff_census.requires_operation_coverage
        success_required = holdfast_handoff_census.requires_packet_success
        instance_required = holdfast_handoff_census.requires_packet_instance
        execution_required = holdfast_handoff_census.requires_packet_execution
        sentry_required = holdfast_handoff_census.requires_packet_sentry
        roundtrip_required = holdfast_handoff_census.requires_packet_roundtrip
        handoff_required = holdfast_handoff_census.requires_packet_handoff
        schedule_required = holdfast_handoff_census.requires_packet_schedule
        verdict_required = holdfast_handoff_census.requires_packet_verdict
        storage_required = holdfast_handoff_census.requires_packet_storage
        owner_required = holdfast_handoff_census.requires_packet_owner
        if orig_rev == holdfast_handoff_census.STORAGE_REVISION:
            _expect_readiness_error(
                "active pin requires packed packet ownership",
                lambda: holdfast_readiness.verify_active_pin(root), "reused storage without packed caller and owner",
            )
        if orig_rev == holdfast_handoff_census.VERDICT_REVISION:
            _expect_readiness_error(
                "active pin requires packet storage",
                lambda: holdfast_readiness.verify_active_pin(root), "reused verdict without packet storage",
            )
        if orig_rev == holdfast_handoff_census.SCHEDULE_REVISION:
            _expect_readiness_error(
                "active pin requires protected packet verdicts",
                lambda: holdfast_readiness.verify_active_pin(root), "reused schedule without physical verdicts",
            )
        if orig_rev == holdfast_handoff_census.HANDOFF_REVISION:
            _expect_readiness_error(
                "active pin requires packet schedules",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale callback handoff",
            )
        if orig_rev == holdfast_handoff_census.ROUNDTRIP_REVISION:
            _expect_readiness_error(
                "active pin requires the callback and restart handoff",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale caller proof",
            )
        if orig_rev == holdfast_handoff_census.SENTRY_REVISION:
            _expect_readiness_error(
                "active pin requires the caller round trip",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet inputs",
            )
        if orig_rev == holdfast_handoff_census.PACKET_EXECUTION_REVISION:
            _expect_readiness_error(
                "active pin requires the sentry",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale guarded entry",
            )
        if orig_rev == holdfast_handoff_census.PACKET_INSTANCE_REVISION:
            _expect_readiness_error(
                "active pin requires the linked packet execution",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet execution",
            )
        if orig_rev == holdfast_handoff_census.PACKET_SUCCESS_REVISION:
            _expect_readiness_error(
                "active pin requires the Clight instance and protected histories",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale conditional execution",
            )
        if orig_rev == holdfast_handoff_census.COVERAGE_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight success and publication replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale operation inventory",
            )
        if orig_rev == holdfast_handoff_census.REJECTION_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight operation inventory",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale rejection replay",
            )
        if orig_rev == holdfast_handoff_census.HEADER_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight rejection replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale header replay",
            )
        if orig_rev == holdfast_handoff_census.DECISION_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight header replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale checksum decision",
            )
        if orig_rev == holdfast_handoff_census.SLOT_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight decision replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale checksum loop",
            )
        if orig_rev == holdfast_handoff_census.NATIVE_V2_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight caller and loop replays",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale checksum call",
            )
        if orig_rev == holdfast_handoff_census.REPRESENTATION_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight read replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet read",
            )
        if orig_rev in (holdfast_handoff_census.CLIGHT_REVISION, holdfast_handoff_census.SESSION_REVISION):
            _expect_readiness_error(
                "active pin requires the packet Clight representation replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet representation",
            )
        if orig_rev == holdfast_handoff_census.RECONSTRUCTION_REVISION:
            _expect_readiness_error(
                "active pin requires the packet Clight replay",
                lambda: holdfast_readiness.verify_active_pin(root), "reused stale packet Clight replay",
            )

        def historical(check: Callable[[str], bool]) -> Callable[[str], bool]:
            return lambda rev: check(orig_rev if rev == active_rev else rev)

        requirements = (
            owner_required, storage_required, verdict_required, schedule_required, handoff_required,
            roundtrip_required, sentry_required,
            execution_required,
            instance_required, success_required, coverage_required, rejection_required, header_required,
            decision_required, loop_required, read_required, representation_required, clight_required,
            reconstruction_required, file_required,
        )
        with (
            ExitStack() as checks,
            patch.multiple(
                holdfast_readiness,
                _PRE_RETURN_SYNTAX_REVISIONS=historical_returns,
                _PRE_HELPER_SYNTAX_REVISIONS=historical_helpers,
                _PRE_BODY_SYNTAX_REVISIONS=historical_bodies,
                _PRE_CONTRACT_REVISIONS=historical_contracts,
            ),
        ):
            for check in requirements:
                checks.enter_context(patch.object(holdfast_handoff_census, check.__name__, historical(check)))
            scorecard = holdfast_readiness.verify_active_pin(root)
            ensure(scorecard["pin_ok"] is True, "reused pin_ok must be True")
            ensure(scorecard["cross_bundle_toolchain_consistent"] is True, "reused toolchain must match")
            ensure(scorecard["primetime_ready"] is False, "reused primetime_ready must remain False")
            ensure(scorecard["revision"] == active_rev
                   and scorecard["copy_service_target_replay"]["artifact_revision"] == orig_rev,
                   "reused target replay must retain its full historical artifact revision")
            reuse_dir = ev_root / Path(q25bb_path).parent
            reused_comparison = json.loads((reuse_dir / "comparison.json").read_bytes())
            reused_comparison["matching_native_exit_comparisons"] += 1
            (reuse_dir / "comparison.json").write_bytes(json.dumps(reused_comparison).encode("utf-8"))
            pin["replays"]["q25bb"]["sha256"] = _refresh_manifest_member(reuse_dir, "comparison.json")
            holdfast_pin.write_pin(root, pin)
            holdfast_pin.sync_documents(root, pin)
            _expect_readiness_error(
                "active comparison differs from full replay: matching_native_exit_comparisons",
                lambda: holdfast_readiness.verify_active_pin(root), "reused comparison drift",
            )


def _packet_entry_target_identities() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp)
        _write_portable_bundle(bundle, revision=PRE_LENGTH_REVISION)
        handoff_path = bundle / "handoff.json"
        handoff = json.loads(handoff_path.read_bytes())
        tools = handoff["verifiedos_tools"]
        for role, record in tools.items():
            record["path"] = f"/qualified/{role}"
        live: dict[str, Any] = {
            "ran": True, "accepted": True, "sail_executed": True, "ccomp_used": True, "target_tools": deepcopy(tools),
        }
        handoff.update(run_live_checks=True, local_producers={"Q25ap": {"live_check": live}})
        report = json.loads((bundle / "protected/report.json").read_bytes())
        report["producers"] = {"configuration": tools["profile"], "simulator": tools["simulator"], "ccomp": tools["ccomp"]}
        qualification: dict[str, Any] = {
            "producer_revision": PRE_LENGTH_REVISION,
            "execution_inputs": {"compcert_available": True, "files": deepcopy(tools)},
        }

        def write_member(path: str, doc: dict[str, Any]) -> str:
            raw = json.dumps(doc).encode()
            (bundle / path).write_bytes(raw)
            return hashlib.sha256(raw).hexdigest()

        def portable() -> dict[str, Any]:
            handoff["protected_entry"]["report_sha256"] = write_member("protected/report.json", report)
            handoff["packet_replay"]["receipt_sha256"] = write_member("packet/qualification.json", qualification)
            handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
            write_member("handoff.json", handoff)
            return holdfast_readiness.verify_portable_bundle(bundle, expected_revision=PRE_LENGTH_REVISION)

        ensure(portable()["packet_entry_tools"] == tools, "portable packet replays bind the three live target tools")
        qualification["producer_revision"] = "f" * 40
        _expect_readiness_error("packet qualification producer_revision", portable, "substituted qualification revision")
        qualification["producer_revision"] = PRE_LENGTH_REVISION
        for role in tools:
            live["target_tools"][role]["path"] += ".other"
            _expect_readiness_error("live target tools differ", portable, f"alternate live {role} path")
            live["target_tools"][role] = deepcopy(tools[role])
        for field in ("ccomp_used", "sail_executed"):
            live[field] = 1
            _expect_readiness_error("live compiler and Sail execution", portable, f"non-Boolean live {field}")
            live[field] = True
        report["producers"]["ccomp"] = tools["simulator"]
        _expect_readiness_error("protected report target tools", portable, "rehashed portable protected report")
        report["producers"]["ccomp"] = tools["ccomp"]
        qualification["execution_inputs"]["files"].pop("profile")
        _expect_readiness_error("qualification target tools", portable, "rehashed packet qualification with missing profile")

        successor = {**handoff, "git_revision": "f" * 40, "scope": "holdfast-freehold-handoff-v1"}
        successor["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(successor)
        _expect_readiness_error("target tool field", lambda: holdfast_readiness.verify_handoff_payload(successor),
                                "legacy tools field on a FreeHold receipt")
        successor["freehold_tools"] = successor.pop("verifiedos_tools")
        del live["target_tools"]
        successor["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(successor)
        _expect_readiness_error("live target tools differ", lambda: holdfast_readiness.verify_handoff_payload(successor),
                                "entire live tool inventory omitted from a successor")

        verified = {
            "revision": PRE_LENGTH_REVISION,
            "packet_entry_tools": tools, "manifest_sha256": "a" * 64, "packet_source_core": None, "packet_entry_bridge": None,
        }
        receipt = {"verifiedos_tools": deepcopy(tools), "manifest_sha256": verified["manifest_sha256"]}
        audit: dict[str, Any] = {
            "production_admission": False, "rocq_verified": True, "axioms": [], "sail_executed": True, "ccomp_used": True,
            "sail_producers": {k: tools[k] for k in ("simulator", "profile")}, "ccomp_producer": deepcopy(tools["ccomp"]),
            "raw_entry_exclusion": {"guard_binding": "STB_GLOBAL", "raw_binding": "STB_LOCAL"},
            "cold_branch_control": {"scanner_refused": True, "sail_passing_trace_matches": True},
        }

        def retained() -> dict[str, Any] | None:
            write_member("packet-entry-audit.json", audit)
            return holdfast_readiness._verify_readiness_audits(
                bundle, tools["simulator"]["sha256"], tools["profile"]["sha256"], {}, verified, receipt,
            )

        audits = retained()
        ensure(audits is not None and audits["Q25ap_entry_audit"]["target_tools"] == tools, "retained identities must match")
        audit["ccomp_used"] = False
        _expect_readiness_error("requires compiler and Sail execution", retained, "audit without compiler execution")
        audit["ccomp_used"] = True
        audit["ccomp_producer"]["sha256"] = tools["profile"]["sha256"]
        _expect_readiness_error("retained target tools", retained, "unrelated retained compiler")
        audit["ccomp_producer"] = tools["ccomp"]
        audit["sail_producers"]["profile"] = tools["profile"] | {"path": "/other/model/config/verifiedos.json"}
        _expect_readiness_error("retained target tools", retained, "same profile bytes at an unrelated path")
        audit["sail_producers"]["profile"] = tools["profile"]
        receipt["manifest_sha256"] = "b" * 64
        _expect_readiness_error("verification receipt", retained, "different verified handoff")


def _refuses_tampered_readiness_audit_receipts() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        q25ba_dir = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
        handoff = json.loads(gzip.decompress((q25ba_dir / "verifiedos-handoff.json.gz").read_bytes()).decode("utf-8"))
        project = holdfast_handoff_census.handoff_project(handoff["git_revision"])
        sim_sha = handoff[f"{project}_tools"]["simulator"]["sha256"]
        prof_sha = handoff[f"{project}_tools"]["profile"]["sha256"]

        def _write_q25ba_json(name: str, payload: dict[str, Any]) -> None:
            raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (q25ba_dir / name).write_bytes(raw)
            manifest_path = q25ba_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"][name] = {
                "path": name,
                "encoding": "identity",
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _recompute_pin_replay_sha(root, "q25ba", hashlib.sha256(manifest_path.read_bytes()).hexdigest())

        ea_path = q25ba_dir / "packet-entry-audit.json"
        valid_ea: dict[str, Any] = json.loads(ea_path.read_bytes()) if ea_path.is_file() else {
            "production_admission": False,
            "rocq_verified": True,
            "axioms": [],
            "cases": [{"name": f"c{i}"} for i in range(10)],
            "theorems": [f"t{i}" for i in range(9)],
            "sail_producers": {"simulator": {"sha256": sim_sha}, "profile": {"sha256": prof_sha}},
            "raw_entry_exclusion": {"guard_binding": "STB_GLOBAL", "raw_binding": "STB_LOCAL"},
            "cold_branch_control": {"scanner_refused": True, "sail_passing_trace_matches": True},
        }
        sc_path = q25ba_dir / "packet-source-core.json"
        valid_sc = (
            json.loads(sc_path.read_bytes()) if sc_path.is_file() else {
                "accepted": True,
                "deployed_claims_closed": False,
                "rocq": {"rocq_verified": True, "axioms": [], "core_theorems": ["a"], "binding_theorems": ["b"]},
            }
        )
        valid_st = {
            "production_admission": False,
            "rocq_replay": {"replayed": True, "search_disabled": True, "zero_axioms": True, "reported_axioms": []},
            "counts": {"discharged_in_fragment": 5, "negative_controls_refused": 4},
        }

        _write_q25ba_json("packet-entry-audit.json", valid_ea)
        if not sc_path.is_file():
            _write_q25ba_json("packet-source-core.json", valid_sc)
        _write_q25ba_json("smt-trial.json", valid_st)
        ok_card = holdfast_readiness.verify_active_pin(root)
        ensure("q25fe_reflective_smt_checker" in ok_card["ready_locally"], "expected readiness audit flags")

        for required, name, flag, field, control in (
            (holdfast_handoff_census.requires_representation, "representation",
             "q25ba_internal_clight_and_compcert_memory", "memory", "shifted_store_refused"),
            (holdfast_handoff_census.requires_packet_read, "read",
             "q25ba_conditional_checksum_call", "execution", "changed_call_result_refused"),
            (holdfast_handoff_census.requires_packet_loop, "caller",
             "q25ba_conditional_checksum_caller_and_loop", "caller", "length_as_index_refused"),
            (holdfast_handoff_census.requires_packet_loop, "loop",
             "q25ba_conditional_checksum_caller_and_loop", "loop", "changed_seed_refused"),
            (holdfast_handoff_census.requires_packet_decision, "decision",
             "q25ba_conditional_checksum_decision", "decision", "reversed_comparison_refused"),
            (holdfast_handoff_census.requires_packet_decision, "decision",
             "q25ba_rejection_entry_memory", "decision", "shortened_scrub_refused"),
            (holdfast_handoff_census.requires_packet_header, "header",
             "q25ba_conditional_header_reads", "header", "checksum_as_flags_index_refused"),
            (holdfast_handoff_census.requires_rejections, "header",
             "q25ba_conditional_framing_to_decision", "fill", "framing_to_decision_proved"),
            (holdfast_handoff_census.requires_rejections, "header",
             "q25ba_conditional_rejection_returns", "rejections", "framing_to_rejection_proved"),
            (holdfast_handoff_census.requires_operation_coverage, "header",
             "q25ba_conditional_operation_inventory", "operation_coverage", "address_as_move_refused"),
        ):
            if not required(handoff["git_revision"]):
                continue
            ensure(flag in ok_card["ready_locally"], f"missing verified Clight {name}")
            path = q25ba_dir / f"packet-{name}.json"
            original = path.read_bytes()
            manifest_path = q25ba_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            del manifest["files"][path.name]
            manifest_path.write_bytes(json.dumps(manifest).encode())
            _recompute_pin_replay_sha(root, "q25ba", hashlib.sha256(manifest_path.read_bytes()).hexdigest())
            _expect_readiness_error(
                f"q25ba manifest member {path.name}",
                lambda: holdfast_readiness.verify_active_pin(root),
                f"unlisted {name} still present on disk",
            )
            altered = json.loads(original)
            altered[field][control] = False
            _write_q25ba_json(path.name, altered)
            pilot = q25ba_dir / "pilot-review.json"
            index = None
            if name == "decision":
                _expect_readiness_error(
                    "pilot report bytes mismatch", lambda: holdfast_readiness.verify_active_pin(root),
                    f"changed {control} under the original pilot digest",
                )
                index = json.loads(pilot.read_bytes())
                index["files_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                _write_q25ba_json(pilot.name, index)
            _expect_readiness_error(
                f"packet Clight {name} differs",
                lambda: holdfast_readiness.verify_active_pin(root),
                f"rehashed {name} with missing {control}",
            )
            path.write_bytes(original)
            _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba_dir, path.name))
            if index is not None:
                index["files_sha256"][path.name] = hashlib.sha256(original).hexdigest()
                _write_q25ba_json(pilot.name, index)

        bad_ea = json.loads(json.dumps(valid_ea))
        bad_ea["cold_branch_control"]["scanner_refused"] = False
        _write_q25ba_json("packet-entry-audit.json", bad_ea)
        _expect_readiness_error(
            "cold-branch scalar-profile control failed",
            lambda: holdfast_readiness.verify_active_pin(root),
            "tampered packet-entry-audit",
        )
        if "entry_bridge" in valid_ea:
            bad_bridge = deepcopy(valid_ea)
            bad_bridge["entry_bridge"]["premises"].pop()
            _write_q25ba_json("packet-entry-audit.json", bad_bridge)
            _expect_readiness_error(
                "entry bridge differs from handoff",
                lambda: holdfast_readiness.verify_active_pin(root),
                "retained entry bridge with mismatched metadata and updated outer manifest",
            )
        _write_q25ba_json("packet-entry-audit.json", valid_ea)

        bad_sc = json.loads(json.dumps(valid_sc))
        bad_sc["deployed_claims_closed"] = True
        sc_raw = sc_path.read_bytes()
        _write_q25ba_json("packet-source-core.json", bad_sc)
        _expect_readiness_error(
            "deployed_claims_closed False|SHA-256 mismatch with receipt",
            lambda: holdfast_readiness.verify_active_pin(root),
            "tampered packet-source-core",
        )
        sc_path.write_bytes(sc_raw)
        _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba_dir, sc_path.name))

        bad_st = json.loads(json.dumps(valid_st))
        bad_st["rocq_replay"]["search_disabled"] = False
        _write_q25ba_json("smt-trial.json", bad_st)
        _expect_readiness_error(
            "search-off zero-axiom",
            lambda: holdfast_readiness.verify_active_pin(root),
            "tampered smt-trial",
        )


def _source_core_coverage_matches_retained_reports() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "FreeHold"
        _copy_pin_checkout(root)
        pin = holdfast_pin.load_pin(root)
        q25ba = root / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
        handoff_name = "verifiedos-handoff.json.gz"
        verify_name = "handoff-verify.json"
        core_name = "packet-source-core.json"
        handoff = json.loads(gzip.decompress((q25ba / handoff_name).read_bytes()))
        verify = json.loads((q25ba / verify_name).read_bytes())
        core = json.loads((q25ba / core_name).read_bytes())
        comparison = json.loads((q25ba / "comparison.json").read_bytes())
        sub = comparison["readiness_audits"]["Q25at_source_core"]

        def write_member(name: str, payload: dict[str, Any]) -> None:
            raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode()
            path = q25ba / name
            path.write_bytes(gzip.compress(raw) if path.suffix == ".gz" else raw)
            _recompute_pin_replay_sha(root, "q25ba", _refresh_manifest_member(q25ba, name))

        def write_handoff(payload: dict[str, Any], receipt: dict[str, Any]) -> None:
            payload["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(payload)
            write_member(handoff_name, payload)
            rebound = {**receipt, "manifest_sha256": payload["manifest_sha256"]}
            # A source-proof control must still reach the proof-specific
            # reader when the producer has recomputed the census counts.
            for key, field in (("source_closure_count", "source_closure"),
                               ("local_producer_count", "local_producers")):
                if key in rebound:
                    rebound[key] = len(payload[field])
            write_member(verify_name, rebound)

        coverage = {
            **core,
            "rocq": {key: value for key, value in core["rocq"].items() if key not in {"compile_ms", "rocqchk_ms"}},
        }
        handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"] = coverage
        verify["packet_source_core"] = coverage
        write_handoff(handoff, verify)

        verdict = holdfast_readiness.verify_active_pin(root)
        audits = verdict["readiness_audits"]
        ensure(audits["Q25at_source_core"]["handoff_bound"] is True, "source-core handoff must be bound")
        if "q25ar_retained_producer_census_source_closure" in verdict["ready_locally"]:
            write_member(verify_name, {**verify, "manifest_sha256": handoff["manifest_sha256"],
                                      "source_closure_count": len(handoff["source_closure"]) - 1})
            _expect_readiness_error("producer census count differs", lambda: holdfast_readiness.verify_active_pin(root),
                                    "receipt with a rehashed wrong source closure count")
            write_handoff(handoff, verify)
        neighbor = core["pure_inline_proof_neighbor"]
        if neighbor.get("rocq_verified") is True:
            ensure(audits["Q25at_source_core"]["kernel_erasure"] == neighbor, "kernel erasure requires all three receipts")
        ensure(
            audits["Q25at_source_core"]["source_package"]
            == {key: value for key, value in core["core"]["source_package"].items() if key.endswith("_sha256")},
            "source package digests must match the retained first-slice qualification",
        )
        has_header = "header_program" in core["core"]
        if has_header:
            ensure(audits["Q25at_source_core"]["header_sites"] == 4, "both header reads and comparisons are bound")
        if "length_program" in core["core"]:
            ensure(audits["Q25at_source_core"]["length_sites"] == 5, "all length sites are bound")
        if "framing_program" in core["core"]:
            ensure(audits["Q25at_source_core"]["framing_sites"] == 3, "both framing comparisons and disjointness are bound")
        if "guard_headers" in core["core"]:
            ensure(audits["Q25at_source_core"]["guard_predicates"] == 4, "all four authored guard predicates are bound")
            theorems = ["binding_parses_authored_predicates"]
            if "guard_input_bindings" in core["core"]:
                ensure(audits["Q25at_source_core"]["guard_inputs"] == 5, "all five authored guard inputs are bound")
                theorems.append("binding_parses_authored_guard_inputs")
            ensure(audits["Q25at_source_core"]["predicate_syntax_theorems"] == theorems,
                   "the byte parser equation must appear in the audited theorem inventory")
        if "destination_write_statements" in core["core"]:
            ensure(audits["Q25at_source_core"]["destination_writes"] == 5,
                   "the scrub and all four header writes are bound")
            ensure(audits["Q25at_source_core"]["destination_write_syntax_theorems"]
                   == ["binding_parses_authored_destination_writes"],
                   "the destination write parser equation is bound")
        if "return_statements" in core["core"]:
            ensure(audits["Q25at_source_core"]["returns"] == 5,
                   "all four refusal returns and the accepted result are bound")
            ensure(audits["Q25at_source_core"]["return_syntax_theorems"]
                   == ["binding_parses_authored_returns"], "the return parser equation is bound")
        if "helper_bodies" in core["core"]:
            ensure(audits["Q25at_source_core"]["helper_bodies"] == 2, "both authored helper bodies are bound")
            ensure(audits["Q25at_source_core"]["helper_calls"] == 2, "both authored helper calls are bound")
            ensure(audits["Q25at_source_core"]["helper_syntax_theorems"]
                   == ["binding_parses_authored_helpers"], "the helper parser equation is bound")
        if "copy_program" in core["core"]:
            ensure(audits["Q25at_source_core"]["copy_sites"] == 8, "header writes, call, slices and payload copy are bound")
            ensure(audits["Q25at_source_core"]["copy_program"] == core["core"]["copy_program"], "copy program is bound")
        if "binding_protocol_error_scrub_extent" in core["rocq"]["binding_theorems"]:
            ensure(audits["Q25at_source_core"]["scrub_calls"] == core["core"]["scrub_calls"], "scrub extent is bound")
        if "returned_view" in core["core"]:
            ensure(
                audits["Q25at_source_core"]["returned_view"] == core["core"]["returned_view"],
                "returned view and its source spans are bound",
            )
        if "runtime_projection_sha256" in core["core"]:
            ensure(audits["Q25at_source_core"]["checksum_sites"] == 6, "all checksum sites are bound")
            ensure(
                audits["Q25at_source_core"]["checksum_program"] == core["core"]["checksum_program"],
                "checksum program is bound",
            )
            ensure(
                audits["Q25at_source_core"]["runtime_projection_sha256"] == core["core"]["runtime_projection_sha256"],
                "all four runtime projection digests are bound",
            )
            ensure(audits["Q25at_source_core"]["composed_proof_units"] == core["rocq"]["unit_sha256"],
                   "the compiled composed proof units are bound")
            ensure(
                audits["Q25ap_entry_audit"]["entry_bridge"]
                == handoff["local_producers"]["Q25ap"]["live_check"]["entry_bridge"],
                "the abstract entry bridge is bound to the retained audit",
            )

        for field, message in (
            ("tools/rocq/packet_authored_core.v", "packet_authored_core.v"),
            ("tools/toolchain/packet_source_core.py", "producer differs from the committed closure"),
            ("examples/first_slice.hf", "committed validator"),
        ):
            altered = deepcopy(handoff)
            altered["source_closure"][field] = "f" * 64
            if field.endswith(".v"):
                del altered["source_closure"][field]
            write_handoff(altered, verify)
            _expect_readiness_error(message, lambda: holdfast_readiness.verify_active_pin(root), field)

        write_handoff(handoff, verify)
        bad_core = deepcopy(core)
        bad_core["core"]["proof_erasure_runtime_projection_identical"] = 1
        write_member(core_name, bad_core)
        sub["sha256"] = hashlib.sha256((q25ba / core_name).read_bytes()).hexdigest()
        write_member("comparison.json", comparison)
        _expect_readiness_error(
            "coverage differs from handoff",
            lambda: holdfast_readiness.verify_active_pin(root),
            "source-core report with a rehashed type substitution",
        )
        write_member(core_name, core)
        sub["sha256"] = hashlib.sha256((q25ba / core_name).read_bytes()).hexdigest()
        write_member("comparison.json", comparison)

        no_verdict_coverage = {key: value for key, value in verify.items() if key != "packet_source_core"}
        write_handoff(handoff, no_verdict_coverage)
        _expect_readiness_error(
            "handoff-verify.packet_source_core",
            lambda: holdfast_readiness.verify_active_pin(root),
            "omitted verification receipt coverage",
        )

        no_manifest_coverage = deepcopy(handoff)
        del no_manifest_coverage["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        write_handoff(no_manifest_coverage, verify)
        _expect_readiness_error(
            "missing packet source-core coverage",
            lambda: holdfast_readiness.verify_active_pin(root),
            "omitted source-core coverage required by the verification receipt",
        )
        write_handoff(no_manifest_coverage, no_verdict_coverage)
        if has_header:
            _expect_readiness_error(
                "missing packet source-core coverage",
                lambda: holdfast_readiness.verify_active_pin(root),
                "omitted both coverage copies with a retained header audit",
            )
        else:
            legacy_audits = holdfast_readiness.verify_active_pin(root)["readiness_audits"]
            ensure("handoff_bound" not in legacy_audits["Q25at_source_core"], "legacy source-core receipt stays unbound")


def _source_core_handoff(bundle: Path, *, revision: str, producer_sha: str) -> dict[str, Any]:
    _write_portable_bundle(bundle, revision=revision)
    handoff = json.loads((bundle / "handoff.json").read_bytes())
    source_path = "examples/first_slice.hf"
    producer_path = "tools/toolchain/packet_source_core.py"
    proof_path = "tools/rocq/packet_authored_core.v"
    source_sha = "b" * 64
    handoff["source_closure"] = {source_path: source_sha, producer_path: producer_sha, proof_path: "c" * 64}
    handoff["run_live_checks"] = handoff["replay_rocq"] = True
    program = {"magic_offset": 0, "magic_byte": 86, "flags_offset": 3, "flags_byte": 1}
    core: dict[str, Any] = {
        "deployed_claims_closed": False,
        "source_package": {"source_sha256": source_sha},
        "header_program": program,
        "header_sites": [
            {"operation": "magic byte read", "span": [21, 27]},
            {"operation": "magic comparison", "span": [50, 63]},
            {"operation": "flags byte read", "span": [31, 37]},
            {"operation": "flags comparison", "span": [67, 80]},
        ],
        "steps": [{"step": "StepCheckFraming", "span": [0, 20]}, {"step": "StepCheckHeader", "span": [45, 100]}],
        "return_paths": [{"exit": "BadMagicOrFlags", "predicate_span": [50, 80]}],
    }
    rocq: dict[str, Any] = {
        "rocq_verified": True,
        "axioms": [],
        "binding_sha256": "d" * 64,
        "core_theorems": [
            "authored_header_matches_reference", "authored_header_reads_present_bytes", "authored_header_case_controls",
        ],
        "binding_theorems": ["binding_header_matches_reference", "binding_header_reads_present_bytes"],
    }
    coverage = {"schema": 1, "item": "Q25at", "accepted": True, "deployed_claims_closed": False, "core": core, "rocq": rocq}
    live = {
        "ran": True, "accepted": True, "check": "frontend-qualification", "rocq_verified": True,
        "example_sources": {source_path: source_sha}, "packet_source_core": coverage,
    }
    handoff["local_producers"] = {"Q25at": {"live_check": live, "optional_sibling_modules": {producer_path: producer_sha}}}
    return handoff


def _header_source_core_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        handoff = _source_core_handoff(
            Path(tmp), revision=PRE_LENGTH_REVISION,
            producer_sha="608ddf8d42875283d9eb6e3256d148743db6c28d4eb208c4281c0f0c38b72797",
        )
    live = handoff["local_producers"]["Q25at"]["live_check"]
    coverage = live["packet_source_core"]
    core = coverage["core"]
    rocq = coverage["rocq"]
    program = core["header_program"]

    def verify() -> dict[str, Any]:
        handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
        return holdfast_readiness.verify_handoff_payload(handoff)

    ensure(verify()["packet_source_core"] == coverage, "the checked header program and its source sites are retained")
    program["magic_offset"] = False
    _expect_readiness_error("header program", verify, "Boolean magic offset")
    program["magic_offset"] = 0
    core["header_sites"][0]["span"] = [10, 17]
    _expect_readiness_error("reads after framing", verify, "header read span before the framing guard")
    core["header_sites"][0]["span"] = [21, 27]
    rocq["binding_theorems"].clear()
    _expect_readiness_error("header proof inventory", verify, "omitted header binding theorems")

    del core["header_program"], core["header_sites"]
    rocq["core_theorems"].clear()
    _expect_readiness_error("header program", verify, "omitted header evidence with a bound header producer")
    del live["packet_source_core"]
    _expect_readiness_error("missing packet source-core coverage", verify, "omitted source-core audit with a bound header producer")


def _span_source_core_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp)
        revision = "94a5d8832267a9db640c1b575ca7a3315ab74b15"
        handoff = _source_core_handoff(bundle, revision=revision, producer_sha="e" * 64)
        coverage = handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        core = coverage["core"]
        core["framing_program"] = {"destination_minimum": 8, "packet_minimum": 4}
        core["framing_sites"] = [
            {"operation": "destination extent", "span": [2, 5]},
            {"operation": "packet extent", "span": [7, 11]},
            {"operation": "disjoint call", "span": [13, 17]},
        ]
        core["length_program"] = {"byte_offset": 1, "payload_limit": 4, "packet_offset": 4, "destination_offset": 4}
        core["length_sites"] = [
            {"operation": "length byte read", "span": [28, 30]},
            {"operation": "length widening", "span": [38, 42]},
            {"operation": "payload limit", "span": [104, 110]},
            {"operation": "packet extent", "span": [114, 123]},
            {"operation": "destination extent", "span": [126, 135]},
        ]
        core["steps"].extend([
            {"step": "StepCheckLength", "span": [100, 150]},
            {"step": "StepCheckChecksum", "span": [160, 175]},
        ])
        core["return_paths"] = [
            {"exit": "FramingShort", "outcome": "Err", "readonly_view": False, "predicate_span": [1, 18]},
            {"exit": "BadMagicOrFlags", "outcome": "Err", "readonly_view": False, "predicate_span": [50, 80]},
            {"exit": "LengthOutOfBounds", "outcome": "Err", "readonly_view": False, "predicate_span": [104, 135]},
            {"exit": "ChecksumRejected", "outcome": "Err", "readonly_view": False, "predicate_span": [161, 169]},
            {"exit": "ValidatedPacket", "outcome": "Ok", "readonly_view": True, "span": [215, 220]},
        ]
        coverage["rocq"]["core_theorems"].extend([
            "authored_length_matches_reference",
            "authored_length_read_present",
            "authored_length_guards_payload_extents",
            "authored_length_case_controls",
            "authored_framing_matches_reference",
            "authored_framing_accepts_disjoint_backing",
            "authored_framing_case_controls",
        ])
        coverage["rocq"]["binding_theorems"].extend([
            "binding_length_matches_reference",
            "binding_length_read_present",
            "binding_length_guards_payload_extents",
            "binding_framing_sites_present",
            "binding_framing_matches_reference",
            "binding_framing_accepts_disjoint_backing",
        ])
        core["copy_program"] = {
            "header_writes": [[0, 0], [1, 1], [2, 2], [3, 3]], "destination_offset": 4, "packet_offset": 4,
        }
        core["copy_sites"] = [
            {"operation": "header write", "index": 0, "span": [180, 183]},
            {"operation": "header write", "index": 1, "span": [185, 188]},
            {"operation": "header write", "index": 2, "span": [190, 193]},
            {"operation": "header write", "index": 3, "span": [195, 198]},
            {"operation": "payload helper call", "span": [200, 210]},
            {"operation": "destination slice", "span": [225, 230]},
            {"operation": "packet slice", "span": [235, 240]},
            {"operation": "payload copy", "span": [245, 250]},
        ]
        core["scrub_calls"] = [{"target": "dst", "offset": 0, "length": 8, "fill": 0, "span": [20, 21]}]
        core["steps"].insert(1, {"step": "StepScrubWorkArea", "span": [20, 21]})
        core["steps"].extend([
            {"step": "StepCopyPayload", "span": [200, 210]},
            {"step": "StepReturnReadOnlyView", "span": [215, 220]},
        ])
        coverage["rocq"]["core_theorems"].extend([
            "authored_copy_case_controls", "authored_core_accepted_destination_matches_reference",
            "authored_core_protocol_error_scrub_extent",
        ])
        coverage["rocq"]["binding_theorems"].extend([
            "binding_copy_sites_present", "binding_accepted_destination_matches_reference",
            "binding_protocol_error_scrub_extent",
        ])
        core["returned_view"] = {
            "origin": "dst", "offset": 4, "length_binding": "payloadLen", "read_only": True,
            "slice_span": [216, 217], "read_only_span": [216, 219],
        }
        coverage["rocq"]["core_theorems"].extend([
            "authored_core_accepted_returns_readonly_view",
            "authored_core_returned_view_reads_payload",
            "authored_core_rejected_returns_no_view",
            "authored_returned_view_case_controls",
        ])
        coverage["rocq"]["binding_theorems"].extend([
            "binding_accepted_returns_readonly_view",
            "binding_returned_view_reads_payload",
            "binding_rejected_returns_no_view",
        ])
        package = core["source_package"]
        package.update(syntax_sha256="1" * 64, elaboration_sha256="2" * 64, lowered_c_sha256="3" * 64)
        receipt = {
            "producer_revision": revision,
            "source_sha256": package["source_sha256"],
            "gallina_sha256": package["elaboration_sha256"],
            "lowered_c_sha256": package["lowered_c_sha256"],
        }
        provenance = {key: value for key, value in receipt.items() if key.endswith("_sha256")}
        provenance["syntax_sha256"] = package["syntax_sha256"]
        receipt_raw = json.dumps({**receipt, "lowering_provenance": provenance}).encode("utf-8")
        (bundle / "packet" / "qualification.json").write_bytes(receipt_raw)
        handoff["packet_replay"]["receipt_sha256"] = hashlib.sha256(receipt_raw).hexdigest()

        def verify(candidate: dict[str, Any]) -> dict[str, Any]:
            candidate["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(candidate)
            (bundle / "handoff.json").write_text(json.dumps(candidate), encoding="utf-8")
            return holdfast_readiness.verify_portable_bundle(bundle, expected_revision=revision)

        verdict = verify(handoff)
        ensure(verdict["source_core"]["source_package"] == package, "all four source package digests are bound")
        ensure(verdict["source_core"]["length_sites"] == 5, "all five length sites are verified")
        ensure(verdict["source_core"]["length_program"] == core["length_program"], "the checked length program is reported")
        ensure(verdict["source_core"]["framing_sites"] == 3, "all three framing sites are verified")
        ensure(verdict["source_core"]["framing_program"] == core["framing_program"], "the checked framing program is reported")
        ensure(verdict["source_core"]["copy_sites"] == 8, "all eight copy sites are verified")
        ensure(verdict["source_core"]["copy_program"] == core["copy_program"], "the checked copy program is reported")
        ensure(verdict["source_core"]["scrub_calls"] == core["scrub_calls"], "the checked scrub effect is reported")
        ensure(verdict["source_core"]["returned_view"] == core["returned_view"], "the checked returned view is reported")
        ensure(verdict["deployed_claims"]["Q25ba"]["returned_view_authority"] is False, "deployed authority remains open")

        for field in ("syntax_sha256", "elaboration_sha256", "lowered_c_sha256"):
            altered = deepcopy(handoff)
            altered_package = altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]["core"]["source_package"]
            altered_package[field] = package[field][:-1] + "0"
            _expect_readiness_error(
                f"{field} differs from first-slice qualification", lambda candidate=altered: verify(candidate),
                f"substituted final digit of {field} with recomputed manifest digest",
            )

        for message, label, mutate in (
            ("length program", "Boolean length-byte offset", lambda c, r: c["length_program"].update(byte_offset=True)),
            ("length program", "substituted destination offset", lambda c, r: c["length_program"].update(destination_offset=5)),
            ("read and widen after framing", "read before framing",
             lambda c, r: c["length_sites"][0].update(span=[10, 17])),
            ("read and widen after framing", "widen after the header check",
             lambda c, r: c["length_sites"][1].update(span=[101, 104])),
            ("inside the guard before checksum", "extent comparison outside the predicate",
             lambda c, r: c["length_sites"][4].update(span=[131, 138])),
            ("inside the guard before checksum", "checksum before the length guard finishes",
             lambda c, r: c["steps"][4].update(span=[140, 160])),
            ("length proof inventory", "omitted length theorem",
             lambda c, r: r["binding_theorems"].remove("binding_length_guards_payload_extents")),
            ("framing program", "substituted packet minimum", lambda c, r: c["framing_program"].update(packet_minimum=5)),
            ("framing sites must identify", "omitted disjoint call", lambda c, r: c["framing_sites"].pop()),
            ("inside the guard", "disjoint call before the extent checks",
             lambda c, r: c["framing_sites"][2].update(span=[1, 2])),
            ("inside the guard", "disjoint call outside the predicate",
             lambda c, r: c["framing_sites"][2].update(span=[14, 19])),
            ("framing proof inventory", "omitted disjointness theorem",
             lambda c, r: r["binding_theorems"].remove("binding_framing_accepts_disjoint_backing")),
            ("framing proof inventory", "duplicated framing theorem",
             lambda c, r: r["core_theorems"].append("authored_framing_matches_reference")),
            ("copy program", "substituted packet slice offset", lambda c, r: c["copy_program"].update(packet_offset=3)),
            ("copy program", "float destination slice offset", lambda c, r: c["copy_program"].update(destination_offset=4.0)),
            ("copy program", "Boolean source header index", lambda c, r: c["copy_program"]["header_writes"][0].__setitem__(1, False)),
            ("copy sites", "omitted payload copy", lambda c, r: c["copy_sites"].pop()),
            ("copy sites", "Boolean header write index", lambda c, r: c["copy_sites"][0].update(index=False)),
            ("order header writes", "header write before the checksum guard", lambda c, r: c["copy_sites"][0].update(span=[170, 174])),
            ("order header writes", "copy call shifted from its step", lambda c, r: c["copy_sites"][4].update(span=[201, 210])),
            ("order both slices", "payload copy before the packet slice", lambda c, r: c["copy_sites"][7].update(span=[231, 234])),
            ("order both slices", "helper spans overlap the caller",
             lambda c, r: c["copy_sites"][5].update(span=[212, 216])),
            ("copy proof inventory", "omitted destination correspondence",
             lambda c, r: r["binding_theorems"].remove("binding_accepted_destination_matches_reference")),
            ("copy proof inventory", "duplicated copy controls", lambda c, r: r["core_theorems"].append("authored_copy_case_controls")),
            ("scrub must identify one call", "omitted scrub sites", lambda c, r: c["scrub_calls"].clear()),
            ("scrub must zero exactly", "short work-area scrub", lambda c, r: c["scrub_calls"][0].update(length=7)),
            ("scrub must zero exactly", "Boolean scrub fill", lambda c, r: c["scrub_calls"][0].update(fill=False)),
            ("scrub call must match", "scrub call and step disagree", lambda c, r: c["scrub_calls"][0].update(span=[21, 22])),
            ("scrub proof inventory", "omitted scrub extent theorem",
             lambda c, r: r["binding_theorems"].remove("binding_protocol_error_scrub_extent")),
            ("returned view must read", "writable returned view", lambda c, r: c["returned_view"].update(read_only=False)),
            ("returned view must read", "packet-backed view", lambda c, r: c["returned_view"].update(origin="pkt")),
            ("returned view must read", "floating-point view offset", lambda c, r: c["returned_view"].update(offset=4.0)),
            ("returned view must read", "different view extent", lambda c, r: c["returned_view"].update(length_binding="rawLen")),
            ("returned view sites must identify", "conversion outside the return",
             lambda c, r: c["returned_view"].update(read_only_span=[216, 221])),
            ("returned view sites must identify", "conversion does not wrap the slice",
             lambda c, r: c["returned_view"].update(slice_span=[217, 218])),
            ("returned view sites must identify", "success return and step disagree",
             lambda c, r: c["return_paths"][4].update(span=[215, 219])),
            ("invalid ChecksumRejected exit", "refusal claims a view",
             lambda c, r: c["return_paths"][3].update(readonly_view=True)),
            ("returned view must describe all five exits", "omitted refusal", lambda c, r: c["return_paths"].pop(3)),
            ("returned view proof inventory", "omitted returned-byte theorem",
             lambda c, r: r["binding_theorems"].remove("binding_returned_view_reads_payload")),
            ("returned view proof inventory", "duplicated absent-view theorem",
             lambda c, r: r["core_theorems"].append("authored_core_rejected_returns_no_view")),
        ):
            altered = deepcopy(handoff)
            proof = altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
            mutate(proof["core"], proof["rocq"])
            _expect_readiness_error(message, lambda candidate=altered: verify(candidate), label)

        for projection in ("length", "framing", "copy"):
            altered = deepcopy(handoff)
            proof = altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
            del proof["core"][f"{projection}_program"], proof["core"][f"{projection}_sites"]
            for field in ("core_theorems", "binding_theorems"):
                proof["rocq"][field] = [theorem for theorem in proof["rocq"][field] if f"_{projection}_" not in theorem]
            _expect_readiness_error(
                f"{projection} program", lambda candidate=altered: verify(candidate),
                f"omitted {projection} proof with a new producer digest",
            )

        missing = deepcopy(handoff)
        del missing["local_producers"], missing["source_closure"]
        _expect_readiness_error("missing packet source-core coverage", lambda: verify(missing), "omitted all source-core evidence")

        pre_view = deepcopy(handoff)
        pre_view_coverage = pre_view["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        del pre_view_coverage["core"]["returned_view"]
        for field in ("core_theorems", "binding_theorems"):
            pre_view_coverage["rocq"][field] = [claim for claim in pre_view_coverage["rocq"][field] if "_view" not in claim]
        _expect_readiness_error(
            "returned view", lambda: verify(pre_view), "new revision with the entire returned-view audit omitted",
        )
        pre_view["git_revision"] = "4ded1d72e021a409b0da8fc14dc2601a43bd906c"
        pre_view["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(pre_view)
        ensure(
            holdfast_readiness.verify_handoff_payload(pre_view)["packet_source_core"] == pre_view_coverage,
            "earlier write evidence remains readable without the returned-view audit",
        )

        legacy = deepcopy(handoff)
        legacy["git_revision"] = "9e354edceff349c1c94ca749c6c014e65432f1d9"
        legacy_coverage = legacy["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        del legacy_coverage["core"]["copy_program"]
        for field, new_claims in (
            ("core_theorems", ("authored_copy_case_controls", "authored_core_accepted_destination_matches_reference",
                               "authored_core_protocol_error_scrub_extent")),
            ("binding_theorems", ("binding_copy_sites_present", "binding_accepted_destination_matches_reference",
                                  "binding_protocol_error_scrub_extent")),
        ):
            legacy_coverage["rocq"][field] = [claim for claim in legacy_coverage["rocq"][field] if claim not in new_claims]
        legacy["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(legacy)
        ensure(
            holdfast_readiness.verify_handoff_payload(legacy)["packet_source_core"] == legacy_coverage,
            "legacy copy sites remain readable without claiming checked copy coverage",
        )
        legacy["git_revision"] = revision
        _expect_readiness_error("copy program", lambda: verify(legacy), "new revision with all write claims and copy program removed")


def _composed_packet_metadata_refusals() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    q25ba = ROOT / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
    handoff = json.loads(gzip.decompress((q25ba / "verifiedos-handoff.json.gz").read_bytes()))
    revision = handoff["git_revision"]

    def verify(candidate: dict[str, Any]) -> dict[str, Any]:
        candidate["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(candidate)
        return holdfast_readiness.verify_handoff_payload(candidate, expected_revision=revision)

    verified = verify(handoff)
    ensure(verified["packet_entry_bridge"]["deployed_claims_closed"] is False, "bridge is not deployed evidence")
    ensure(verified["packet_source_core"]["deployed_claims_closed"] is False, "composed source proof is not deployed evidence")

    for message, label, mutate in (
        ("checksum program", "missing checksum projection", lambda c, r, n: c.pop("checksum_program")),
        ("checksum program", "numeric type mismatch", lambda c, r, n: c["checksum_program"].update(start=False)),
        ("checksum expected byte offset", "missing expected byte offset", lambda c, r, n: c.pop("expected_checksum_offset")),
        ("checksum sites", "missing helper site", lambda c, r, n: c["checksum_sites"].pop()),
        ("checksum sites", "wrong helper-site kind", lambda c, r, n: c["checksum_sites"][1].update(operation="seed")),
        ("checksum proof inventory", "omitted checksum theorem",
         lambda c, r, n: r["core_theorems"].remove("authored_checksum_reads_payload_prefix")),
        ("composed proof inventory", "omitted composed theorem",
         lambda c, r, n: r["binding_theorems"].remove("binding_elaborated_execution")),
        ("composed proof inventory", "duplicated composed theorem",
         lambda c, r, n: r["binding_theorems"].append("binding_elaborated_classifier")),
        ("proof-unit inventory", "omitted proof unit", lambda c, r, n: r["unit_sha256"].pop("packet_elaborated_execution.v")),
        ("proof-unit digest differs from source closure", "substituted composition unit digest",
         lambda c, r, n: r["unit_sha256"].update({"packet_elaborated_execution.v": "0" * 64})),
        ("generated proof-unit digest differs", "substituted generated elaboration digest",
         lambda c, r, n: r["unit_sha256"].update({"FirstSlice.v": "0" * 64})),
        ("generated proof-unit digest differs", "substituted generated binding digest",
         lambda c, r, n: r["unit_sha256"].update({"PacketAuthoredBinding.v": "0" * 64})),
        ("runtime projection function inventory", "omitted runtime function",
         lambda c, r, n: c["runtime_projection_sha256"].pop("WritePacket8")),
        ("runtime projection", "invalid digest type",
         lambda c, r, n: c["runtime_projection_sha256"].update(WritePacket8=True)),
        ("runtime projection or erasure", "erasure flag type mismatch",
         lambda c, r, n: c.update(proof_erasure_runtime_projection_identical=1)),
        ("runtime projection or erasure", "erased step omission", lambda c, r, n: c["erased_runtime_steps"].pop()),
        ("runtime projection or erasure", "statement count type mismatch", lambda c, r, n: c.update(runtime_statement_count=17.0)),
        ("pure inline proof neighbor", "erased neighbor flag omitted", lambda c, r, n: n.pop("runtime_projection_identical")),
        ("pure inline proof neighbor", "neighbor declaration omitted", lambda c, r, n: n["inline_proof_declarations"].pop()),
    ):
        altered = deepcopy(handoff)
        coverage = altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        mutate(coverage["core"], coverage["rocq"], coverage["pure_inline_proof_neighbor"])
        _expect_readiness_error(message, lambda candidate=altered: verify(candidate), label)

    for message, label, mutate in (
        ("entry bridge theorem inventory", "omitted bridge theorem", lambda b: b["theorems"].pop()),
        ("entry bridge theorem inventory", "duplicate bridge theorem", lambda b: b["theorems"].append(b["theorems"][0])),
        ("entry bridge premise inventory", "omitted bridge premise", lambda b: b["premises"].pop()),
        ("entry bridge requires zero-axiom", "unexpected assumptions", lambda b: b.update(axioms=["unreviewed"])),
        ("entry bridge requires zero-axiom", "bridge admission overclaim", lambda b: b.update(deployed_claims_closed=True)),
        ("entry bridge requires zero-axiom", "nonboolean proof flag", lambda b: b.update(rocq_verified=1)),
        ("proof-unit inventory", "missing bridge unit", lambda b: b["unit_sha256"].pop("packet_entry_bridge.v")),
        ("proof-unit digest differs from source closure", "substituted bridge unit",
         lambda b: b["unit_sha256"].update({"packet_entry_bridge.v": "f" * 64})),
    ):
        altered = deepcopy(handoff)
        mutate(altered["local_producers"]["Q25ap"]["live_check"]["entry_bridge"])
        _expect_readiness_error(message, lambda candidate=altered: verify(candidate), label)

    missing = deepcopy(handoff)
    del missing["local_producers"]["Q25ap"]["live_check"]["entry_bridge"]
    _expect_readiness_error("Q25ap entry bridge", lambda: verify(missing), "missing entry bridge report")
    del missing["source_closure"]["tools/rocq/packet_entry_bridge.v"]
    reason = (r"composed proof\.source_closure\.packet_entry_bridge\.v"
              if holdfast_handoff_census.requires_rejections(revision) else "Q25ap entry bridge")
    _expect_readiness_error(reason, lambda: verify(missing), "new revision with entire bridge removed")

    historical = HOLDFAST_FIXTURES / "q25ba-94a5d88-20261204/verifiedos-handoff.json.gz"
    older = json.loads(gzip.decompress(historical.read_bytes()))
    older_verified = holdfast_readiness.verify_handoff_payload(older, expected_revision=older["git_revision"])
    ensure(older_verified["packet_entry_bridge"] is None, "historical evidence does not claim a bridge")
    ensure("checksum_program" in older_verified["packet_source_core"]["core"], "historical checksum evidence remains readable")


def _kernel_erasure_receipt_controls() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    member = "verifiedos-handoff.json.gz"
    path = HOLDFAST_FIXTURES / "q25ba-3476540-20261205" / member
    handoff = json.loads(gzip.decompress(path.read_bytes()))
    revision = handoff["git_revision"]

    def verify(candidate: dict[str, Any]) -> dict[str, Any]:
        candidate["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(candidate)
        return holdfast_readiness.verify_handoff_payload(candidate, expected_revision=revision)

    coverage = verify(handoff)["packet_source_core"]
    neighbor = coverage["pure_inline_proof_neighbor"]
    ensure(len(neighbor["theorems"]) == 7 and neighbor["rocq_verified"] is True, "seven audited endpoint equalities")
    for message, label, mutate in (
        ("seven Rocq equalities", "unreplayed proof", lambda n: n.update(rocq_verified=False)),
        ("seven Rocq equalities", "integer replay verdict", lambda n: n.update(rocq_verified=1)),
        ("seven Rocq equalities", "omitted mutable destination", lambda n: n["theorems"].pop()),
        ("seven Rocq equalities", "duplicate result theorem", lambda n: n["theorems"].insert(1, n["theorems"][0])),
        ("swapped destination refusal", "different refusal", lambda n: n.update(refusal_control="swapped_result")),
        ("source package", "different module", lambda n: n["source_package"].update(module="Other")),
        ("matches the original", "clean source reused as neighbor", lambda n: n.update(source_package=coverage["core"]["source_package"])),
        ("proof-unit inventory", "missing prelude", lambda n: n["unit_sha256"].pop("HoldFastPrelude.v")),
        ("comparison differs", "changed comparison proof", lambda n: n["unit_sha256"].update({"PacketProofErasure.v": "e" * 64})),
        ("must be distinct", "same proof unit for both endpoints",
         lambda n: n["unit_sha256"].update({"PacketInstrumented.v": n["unit_sha256"]["PacketOriginal.v"]})),
    ):
        altered = deepcopy(handoff)
        mutate(altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]["pure_inline_proof_neighbor"])
        _expect_readiness_error(message, lambda candidate=altered: verify(candidate), label)

    for container, fields in (("source_package", ("source_sha256", "syntax_sha256", "elaboration_sha256", "lowered_c_sha256")),
                              ("unit_sha256", ("PacketOriginal.v", "PacketInstrumented.v", "HoldFastPrelude.v"))):
        for field in fields:
            altered = deepcopy(handoff)
            altered_neighbor = altered["local_producers"]["Q25at"]["live_check"]["packet_source_core"]["pure_inline_proof_neighbor"]
            altered_neighbor[container][field] = "a" * 64
            _expect_readiness_error("reviewed source and proof units", lambda candidate=altered: verify(candidate), field)

    old = json.loads(gzip.decompress((evidence / "holdfast-q25ba-7281618-20261205" / member).read_bytes()))
    old_coverage = holdfast_readiness.verify_handoff_payload(old, expected_revision=old["git_revision"])["packet_source_core"]
    old_neighbor = old_coverage["pure_inline_proof_neighbor"]
    ensure("rocq_verified" not in old_neighbor, "historical runtime projections predate the kernel erasure proof")
    handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"]["pure_inline_proof_neighbor"] = old_neighbor
    _expect_readiness_error("seven Rocq equalities", lambda: verify(handoff), "entire kernel erasure receipt stripped")


def _authored_guard_predicate_controls() -> None:
    member = "verifiedos-handoff.json.gz"
    handoff = json.loads(gzip.decompress((HOLDFAST_FIXTURES / "q25ba-483efb3-20261205" / member).read_bytes()))
    revision = handoff["git_revision"]

    def verify(candidate: dict[str, Any]) -> dict[str, Any]:
        candidate["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(candidate)
        return holdfast_readiness.verify_handoff_payload(candidate, expected_revision=revision)

    coverage = verify(handoff)["packet_source_core"]
    ensure(len(coverage["core"]["guard_headers"]) == 4, "all four source predicates must be present")
    prior = json.loads(gzip.decompress((HOLDFAST_FIXTURES / "q25ba-3476540-20261205" / member).read_bytes()))
    prior_verified = holdfast_readiness.verify_handoff_payload(prior, expected_revision=prior["git_revision"])
    ensure("guard_headers" not in prior_verified["packet_source_core"]["core"], "historical receipt predates guard parsing")

    def substitute_binding(rocq: dict[str, Any]) -> None:
        earlier = prior_verified["packet_source_core"]["rocq"]["binding_sha256"]
        rocq["binding_sha256"] = earlier
        rocq["unit_sha256"]["PacketAuthoredBinding.v"] = earlier

    magic = coverage["core"]["guard_headers"][1]
    left, right = magic["condition_span"]
    for label, pattern, mutate in (
        ("missing guard", "four authored headers", lambda c, r: c["guard_headers"].pop()),
        ("swapped guards", "same authored branch", lambda c, r: c["guard_headers"].reverse()),
        ("shortened predicate", "same authored branch", lambda c, r: c["guard_headers"][1].update(condition_span=[left, right - 1])),
        ("changed comparison bytes", "frozen validator",
         lambda c, r: c["guard_headers"][1].update(header_hex=magic["header_hex"].replace(b"0x56".hex(), b"0x57".hex()))),
        ("changed checksum operand", "frozen validator",
         lambda c, r: c["guard_headers"][3].update(predicate=["!=", "actualChecksum", "actualChecksum"])),
        ("relocated checksum return", "same authored branch",
         lambda c, r: c["return_paths"][3].update(span=c["return_paths"][1]["span"])),
        ("unreported parser theorem", "parser equation", lambda c, r: r.pop("predicate_syntax_theorems")),
        ("duplicate theorem", "parser equation",
         lambda c, r: r["predicate_syntax_theorems"].extend(r["predicate_syntax_theorems"])),
        ("older generated binding", "reviewed byte parser", lambda c, r: substitute_binding(r)),
    ):
        candidate = deepcopy(handoff)
        audit = candidate["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        mutate(audit["core"], audit["rocq"])
        _expect_readiness_error(pattern, lambda item=candidate: verify(item), label)

    changed_parser = deepcopy(handoff)
    parser_path = "tools/rocq/packet_authored_core.v"
    changed_parser["source_closure"][parser_path] = prior["source_closure"][parser_path]
    changed_rocq = changed_parser["local_producers"]["Q25at"]["live_check"]["packet_source_core"]["rocq"]
    changed_rocq["unit_sha256"]["packet_authored_core.v"] = prior["source_closure"][parser_path]
    _expect_readiness_error("reviewed byte parser", lambda: verify(changed_parser), "older parser and matching closure")

    source = b"abcdefgh"
    core: dict[str, Any] = {"source_package": {"source_sha256": hashlib.sha256(source).hexdigest()}, "guard_headers": [
        {"header_span": [i, i + 2], "header_hex": source[i:i + 2].hex()} for i in range(0, len(source), 2)
    ]}
    holdfast_readiness.verify_packet_guard_source(core, source)
    _expect_readiness_error("source package", lambda: holdfast_readiness.verify_packet_guard_source(core, source[::-1]),
                            "substituted source with unchanged spans")
    core["guard_headers"][0]["header_hex"] = b"cd".hex()
    _expect_readiness_error("committed source window", lambda: holdfast_readiness.verify_packet_guard_source(core, source),
                            "same-length bytes from the wrong guard")
    core["guard_headers"][0].update(header_span=[6, 9], header_hex=source[6:].hex())
    _expect_readiness_error("committed source window", lambda: holdfast_readiness.verify_packet_guard_source(core, source),
                            "source slice extends beyond end of file")


def _authored_guard_input_controls() -> None:
    # Extend the preceding receipt with the reviewed initializer windows and
    # proof identities. This is an offline reader fixture, not a new proof run.
    path = HOLDFAST_FIXTURES / "q25ba-483efb3-20261205" / "packet-source-core.json"
    audit = json.loads(path.read_bytes())
    core, rocq = audit["core"], audit["rocq"]
    revision = "6e00873d5fe0a85ffd954e099cc71fa6cfb75660"
    inputs = {
        name: {"statement_span": [start, start + len(statement)], "value_span": [left, right],
               "statement_hex": statement.hex()}
        for name, start, left, right, statement in (
            ("magic", 11937, 11949, 11955, b"let magic = pkt[0];"),
            ("rawLen", 11961, 11974, 11980, b"let rawLen = pkt[1];"),
            ("expectedChecksum", 11986, 12009, 12015, b"let expectedChecksum = pkt[2];"),
            ("flags", 12021, 12033, 12039, b"let flags = pkt[3];"),
            ("payloadLen", 12045, 12062, 12080, b"let payloadLen = usize.From(rawLen);"),
        )
    }
    core["guard_input_bindings"] = inputs
    rocq["predicate_syntax_theorems"].append("binding_parses_authored_guard_inputs")
    rocq["unit_sha256"].update({
        "packet_authored_core.v": "c7604cafb1323ff07bfde73f0d3f0102ff8ac5385c00143ee82e94ae5b06780c",
        "PacketAuthoredBinding.v": "19dd9a045c0bceed4051f549d99489c89b08af5276f61ded6a60156c2bb1504c",
    })
    rocq["binding_sha256"] = rocq["unit_sha256"]["PacketAuthoredBinding.v"]
    holdfast_readiness.verify_packet_guard_proof(core, rocq, revision)

    def older_binding(report: dict[str, Any]) -> None:
        previous = "dbab1e03b793903bf65a8ace3a1162efe45269380cbd168a6c5610daca7e009b"
        report["binding_sha256"] = previous
        report["unit_sha256"]["PacketAuthoredBinding.v"] = previous

    for label, pattern, mutate in (
        ("missing initializer", "five authored initializers", lambda c, r: c["guard_input_bindings"].pop("rawLen")),
        ("missing projection", "guard input bindings", lambda c, r: c.pop("guard_input_bindings")),
        ("changed read offset", "frozen validator", lambda c, r: c["guard_input_bindings"]["rawLen"].update(
            statement_hex=b"let rawLen = pkt[2];".hex())),
        ("swapped initializers", "frozen validator", lambda c, r: c["guard_input_bindings"].update(
            magic=c["guard_input_bindings"]["flags"], flags=c["guard_input_bindings"]["magic"])),
        ("shortened initializer span", "frozen validator", lambda c, r: c["guard_input_bindings"]["payloadLen"].update(
            value_span=[12062, 12079])),
        ("relocated reported read", "reported execution site", lambda c, r: c["header_sites"][0].update(span=[11949, 11954])),
        ("missing theorem", "parser equations", lambda c, r: r["predicate_syntax_theorems"].pop()),
        ("duplicate theorem", "parser equations", lambda c, r: r["predicate_syntax_theorems"].append(
            "binding_parses_authored_guard_inputs")),
        ("substituted proof parser", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"packet_authored_core.v": "fab413cfda853ca7c851cc3360f555e5cded4d1168b4be035a7f3ee1f5c534b0"})),
        ("older generated binding", "reviewed byte parser", lambda c, r: older_binding(r)),
    ):
        candidate_core, candidate_rocq = deepcopy(core), deepcopy(rocq)
        mutate(candidate_core, candidate_rocq)
        _expect_readiness_error(pattern, lambda c=candidate_core, r=candidate_rocq:
                                holdfast_readiness.verify_packet_guard_proof(c, r, revision), label)

    # A future pin cannot silently inherit the pre-initializer inventory.
    prior = json.loads(path.read_bytes())
    _expect_readiness_error("parser equations", lambda: holdfast_readiness.verify_packet_guard_proof(
        prior["core"], prior["rocq"], "a" * 40), "future pin replaying earlier guard proof")

    # The live source reader checks both sets of byte windows. Construct a
    # synthetic source with exactly those windows and substitute one byte.
    source = bytearray(max(header["header_span"][1] for header in core["guard_headers"]))
    for window in core["guard_headers"]:
        start, end = window["header_span"]
        source[start:end] = bytes.fromhex(window["header_hex"])
    for window in inputs.values():
        span = window["statement_span"]
        encoded = window["statement_hex"]
        if not isinstance(span, list) or not isinstance(encoded, str):
            raise TypeError("guard input fixture has invalid window types")
        start, end = span
        source[start:end] = bytes.fromhex(encoded)
    live_core = deepcopy(core)
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    holdfast_readiness.verify_packet_guard_source(live_core, bytes(source))
    source[11978] = ord("2")
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    _expect_readiness_error("guard input rawLen bytes differ", lambda: holdfast_readiness.verify_packet_guard_source(
        live_core, bytes(source)), "changed source initializer with recomputed source digest")


def _authored_destination_write_controls() -> None:
    # The unchanged source's reviewed write windows and new proof identities
    # extend the preceding receipt. This fixture does not replay Rocq.
    path = HOLDFAST_FIXTURES / "q25ba-6e00873-20261205" / "packet-source-core.json"
    prior = json.loads(path.read_bytes())
    old_revision = "6e00873d5fe0a85ffd954e099cc71fa6cfb75660"
    revision = "faab8f01a17d0b474c9eddab08dec7a315848cd9"
    audit = deepcopy(prior)
    core, rocq = audit["core"], audit["rocq"]
    core["destination_write_statements"] = [
        {"span": [start, start + len(statement)], "statement_hex": statement.hex()}
        for start, statement in (
            (11911, b"dst.Fill(0, 8, 0x00);"),
            (12482, b"dst[0] = magic;"),
            (12502, b"dst[1] = rawLen;"),
            (12523, b"dst[2] = expectedChecksum;"),
            (12554, b"dst[3] = flags;"),
        )
    ]
    theorem = "binding_parses_authored_destination_writes"
    rocq["destination_write_syntax_theorems"] = [theorem]
    rocq["unit_sha256"].update({
        "packet_authored_core.v": "e995a2c85468115a945f670f1508896da21c23c4dd1b3d6c1b5c919ae9193856",
        "PacketAuthoredBinding.v": "6ef7da8a58e9ce6fe238619240775585c0f7f7329351c5b111406542ff663c54",
    })
    rocq["binding_sha256"] = rocq["unit_sha256"]["PacketAuthoredBinding.v"]
    verify = holdfast_readiness.verify_packet_guard_proof
    verify(prior["core"], prior["rocq"], old_revision)
    verify(core, rocq, revision)
    _expect_readiness_error("reviewed byte parser", lambda: verify(prior["core"], prior["rocq"], revision),
                            "new revision uses old generated proof")
    _expect_readiness_error("unaudited destination write", lambda: verify(core, rocq, old_revision),
                            "old revision claims the new theorem")

    for label, pattern, mutate in (
        ("missing statements", "five authored statements", lambda c, r: c.pop("destination_write_statements")),
        ("missing write", "five authored statements", lambda c, r: c["destination_write_statements"].pop()),
        ("reordered writes", "frozen validator", lambda c, r: c["destination_write_statements"].reverse()),
        ("changed statement", "frozen validator", lambda c, r: c["destination_write_statements"][1].update(
            statement_hex=b"dst[0] = flags;".hex())),
        ("shifted scrub site", "reported execution site", lambda c, r: c["scrub_calls"][0].update(span=[11910, 11932])),
        ("shifted write site", "reported execution site", lambda c, r: c["copy_sites"][0].update(span=[12482, 12496])),
        ("wrong write index", "reported execution site", lambda c, r: c["copy_sites"][0].update(index=1)),
        ("missing theorem", "audited parser equation", lambda c, r: r.pop("destination_write_syntax_theorems")),
        ("duplicate theorem", "audited parser equation", lambda c, r: r["destination_write_syntax_theorems"].append(theorem)),
        ("old parser", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"packet_authored_core.v": prior["rocq"]["unit_sha256"]["packet_authored_core.v"]})),
        ("old binding", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"PacketAuthoredBinding.v": prior["rocq"]["unit_sha256"]["PacketAuthoredBinding.v"]})),
        ("old binding summary", "reviewed byte parser", lambda c, r: r.update(binding_sha256=prior["rocq"]["binding_sha256"])),
    ):
        candidate_core, candidate_rocq = deepcopy(core), deepcopy(rocq)
        mutate(candidate_core, candidate_rocq)
        _expect_readiness_error(pattern, lambda c=candidate_core, r=candidate_rocq: verify(c, r, revision), label)

    # Verify the source reader independently on synthetic bytes with the same
    # windows; a rebound source digest must not excuse changed write bytes.
    source = bytearray(max(row["span"][1] for row in core["destination_write_statements"]))
    for rows, span_field, hex_field in (
        (core["guard_headers"], "header_span", "header_hex"),
        (core["guard_input_bindings"].values(), "statement_span", "statement_hex"),
        (core["destination_write_statements"], "span", "statement_hex"),
    ):
        for row in rows:
            start, end = row[span_field]
            source[start:end] = bytes.fromhex(row[hex_field])
    live_core = deepcopy(core)
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    holdfast_readiness.verify_packet_guard_source(live_core, bytes(source))
    source[11911] ^= 1
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    _expect_readiness_error("destination write bytes differ", lambda: holdfast_readiness.verify_packet_guard_source(
        live_core, bytes(source)), "changed source write with recomputed source digest")


def _authored_return_controls() -> None:
    # Review the unchanged source's return byte windows and the proof-unit
    # identities separately from the generated receipt. This is not Rocq replay.
    path = HOLDFAST_FIXTURES / "q25ba-faab8f0-20261206" / "packet-source-core.json"
    prior = json.loads(path.read_bytes())
    old_revision = "faab8f01a17d0b474c9eddab08dec7a315848cd9"
    revision = "6d4c8a208438190dce280a128f95852cbd9e51b1"
    audit = deepcopy(prior)
    core, rocq = audit["core"], audit["rocq"]
    core["return_statements"] = [
        {"span": [start, start + len(statement)], "statement_hex": statement.hex()}
        for start, statement in (
            (11875, b"return Err(FramingShort);"),
            (12136, b"return Err(BadMagicOrFlags);"),
            (12271, b"return Err(LengthOutOfBounds);"),
            (12442, b"return Err(ChecksumRejected);"),
            (12624, b"return Ok(ValidatedPacket(payloadLen, in dst.Slice(4, payloadLen).ReadOnly()));"),
        )
    ]
    theorem = "binding_parses_authored_returns"
    rocq["return_syntax_theorems"] = [theorem]
    rocq["unit_sha256"].update({
        "packet_authored_core.v": "64100b6d61af387608ccd6ce7bf209067e6add60a91ef1b88b8e323a63dfcc98",
        "PacketAuthoredBinding.v": "0332c99f89768624f391c5c5fe63e0668540c8faccfd473c55e8151dbf2e3a03",
    })
    rocq["binding_sha256"] = rocq["unit_sha256"]["PacketAuthoredBinding.v"]
    verify = holdfast_readiness.verify_packet_guard_proof
    verify(prior["core"], prior["rocq"], old_revision)
    verify(core, rocq, revision)
    _expect_readiness_error("reviewed byte parser", lambda: verify(prior["core"], prior["rocq"], revision),
                            "new revision uses old generated proof")
    _expect_readiness_error("unaudited return", lambda: verify(core, prior["rocq"], old_revision),
                            "old revision claims the new return rows")
    _expect_readiness_error("unaudited return", lambda: verify(prior["core"], rocq, old_revision),
                            "old revision claims the new return theorem")

    for label, pattern, mutate in (
        ("missing statements", "five authored statements", lambda c, r: c.pop("return_statements")),
        ("missing return", "five authored statements", lambda c, r: c["return_statements"].pop()),
        ("reordered returns", "frozen validator", lambda c, r: c["return_statements"].reverse()),
        ("duplicated return", "frozen validator", lambda c, r: c["return_statements"].__setitem__(
            1, c["return_statements"][0])),
        ("changed error", "frozen validator", lambda c, r: c["return_statements"][0].update(
            statement_hex=b"return Err(ChecksumRejected);".hex())),
        ("changed success count", "frozen validator", lambda c, r: c["return_statements"][-1].update(
            statement_hex=b"return Ok(ValidatedPacket(rawLen, in dst.Slice(4, payloadLen).ReadOnly()));".hex())),
        ("changed returned view origin", "frozen validator", lambda c, r: c["return_statements"][-1].update(
            statement_hex=b"return Ok(ValidatedPacket(payloadLen, in pkt.Slice(4, payloadLen).ReadOnly()));".hex())),
        ("changed return authority", "frozen validator", lambda c, r: c["return_statements"][-1].update(
            statement_hex=b"return Ok(ValidatedPacket(payloadLen, in dst.Slice(4, payloadLen)));".hex())),
        ("shifted statement", "frozen validator", lambda c, r: c["return_statements"][0].update(span=[11876, 11901])),
        ("shifted successful exit", "reported ValidatedPacket exit", lambda c, r: c["return_paths"][-1].update(
            span=[12625, 12704])),
        ("missing theorem", "audited parser equation", lambda c, r: r.pop("return_syntax_theorems")),
        ("duplicate theorem", "audited parser equation", lambda c, r: r["return_syntax_theorems"].append(theorem)),
        ("substituted theorem", "audited parser equation", lambda c, r: r.update(return_syntax_theorems=["other"])),
        ("old parser", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"packet_authored_core.v": prior["rocq"]["unit_sha256"]["packet_authored_core.v"]})),
        ("old binding", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"PacketAuthoredBinding.v": prior["rocq"]["unit_sha256"]["PacketAuthoredBinding.v"]})),
        ("old binding summary", "reviewed byte parser", lambda c, r: r.update(binding_sha256=prior["rocq"]["binding_sha256"])),
    ):
        candidate_core, candidate_rocq = deepcopy(core), deepcopy(rocq)
        mutate(candidate_core, candidate_rocq)
        _expect_readiness_error(pattern, lambda c=candidate_core, r=candidate_rocq: verify(c, r, revision), label)

    source = bytearray(max(row["span"][1] for row in core["return_statements"]))
    for rows, span_field, hex_field in (
        (core["guard_headers"], "header_span", "header_hex"),
        (core["guard_input_bindings"].values(), "statement_span", "statement_hex"),
        (core["destination_write_statements"], "span", "statement_hex"),
        (core["return_statements"], "span", "statement_hex"),
    ):
        for row in rows:
            start, end = row[span_field]
            source[start:end] = bytes.fromhex(row[hex_field])
    live_core = deepcopy(core)
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    holdfast_readiness.verify_packet_guard_source(live_core, bytes(source))
    source[12624] ^= 1
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    _expect_readiness_error("return bytes differ", lambda: holdfast_readiness.verify_packet_guard_source(
        live_core, bytes(source)), "changed source return with recomputed source digest")


def _authored_helper_controls() -> None:
    path = HOLDFAST_FIXTURES / "q25ba-6d4c8a2-20261206" / "packet-source-core.json"
    prior = json.loads(path.read_bytes())
    audit = deepcopy(prior)
    core, rocq = audit["core"], audit["rocq"]
    checksum, copy = "ComputePacketChecksum", "CopyPacketToDst"

    def window(start: int, raw: bytes, key: str) -> dict[str, Any]:
        return {"span": [start, start + len(raw)], key: raw.hex()}

    core["helper_bodies"] = {
        copy: window(9614, b"{\n    var payloadView = dst.Slice(4, payloadLen);\n"
                     b"    let pktPayload = pkt.Slice(4, payloadLen);\n"
                     b"    payloadView.CopyPrefix(pktPayload, payloadLen);\n}", "body_hex"),
        checksum: window(9943, b"{\n    var u8 acc = 0x5A ^ rawLen;\n    foreach (let i in 0..4usize)\n"
                         b"    {\n        if (i < payloadLen)\n        {\n            acc = acc ^ pkt[4 + i];\n"
                         b"        }\n    }\n    return acc;\n}", "body_hex"),
    }
    core["helper_call_statements"] = {
        checksum: window(12312, b"let actualChecksum = ComputePacketChecksum(in pkt, rawLen, payloadLen);", "statement_hex"),
        copy: window(12574, b"CopyPacketToDst(ref dst, in pkt, payloadLen);", "statement_hex"),
    }
    theorem = "binding_parses_authored_helpers"
    rocq["helper_syntax_theorems"] = [theorem]
    rocq["unit_sha256"].update({
        "packet_authored_core.v": "f9282ed00450f253dd2e20f43f1f0b713e36eeb320fc4f27adda933bc86f72c0",
        "PacketAuthoredBinding.v": "5a769b3c124ced2b70890004bb653443023bbd5f36fa2b8d91d96b283c0c42a8",
    })
    rocq["binding_sha256"] = rocq["unit_sha256"]["PacketAuthoredBinding.v"]
    verify = holdfast_readiness.verify_packet_guard_proof
    old_revision = "6d4c8a208438190dce280a128f95852cbd9e51b1"
    revision = "8cb76e0c6328f3eed1d7ce79494fdd262656a201"
    verify(prior["core"], prior["rocq"], old_revision)
    verify(core, rocq, revision)
    _expect_readiness_error("reviewed byte parser", lambda: verify(prior["core"], prior["rocq"], revision),
                            "new revision uses old helper proof")
    _expect_readiness_error("unaudited helper", lambda: verify(core, rocq, old_revision),
                            "historical revision overclaims helper proof")
    for label, pattern, mutate in (
        ("missing body", "both checksum and copy", lambda c, r: c["helper_bodies"].pop(copy)),
        ("missing call", "both checksum and copy", lambda c, r: c["helper_call_statements"].pop(checksum)),
        ("changed loop", "frozen validator", lambda c, r: c["helper_bodies"][checksum].update(body_hex="00")),
        ("changed call", "frozen validator", lambda c, r: c["helper_call_statements"][copy].update(statement_hex="00")),
        ("shifted helper", "frozen validator", lambda c, r: c["helper_bodies"][copy].update(span=[9613, 9763])),
        ("wrong projected helper site", "inside its authored body", lambda c, r: c["copy_sites"][-1].update(span=[1, 2])),
        ("wrong projected call site", "projected runtime order", lambda c, r: c["copy_sites"][4].update(span=[1, 2])),
        ("missing theorem", "audited parser equation", lambda c, r: r.pop("helper_syntax_theorems")),
        ("duplicate theorem", "audited parser equation", lambda c, r: r["helper_syntax_theorems"].append(theorem)),
        ("changed proof unit", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(
            {"packet_authored_core.v": prior["rocq"]["unit_sha256"]["packet_authored_core.v"]})),
        ("changed binding summary", "reviewed byte parser", lambda c, r: r.update(binding_sha256=prior["rocq"]["binding_sha256"])),
    ):
        candidate_core, candidate_rocq = deepcopy(core), deepcopy(rocq)
        mutate(candidate_core, candidate_rocq)
        _expect_readiness_error(pattern, lambda c=candidate_core, r=candidate_rocq: verify(c, r, revision), label)

    source = bytearray(max(row["span"][1] for row in core["return_statements"]))
    for rows, span_field, hex_field in (
        (core["guard_headers"], "header_span", "header_hex"),
        (core["guard_input_bindings"].values(), "statement_span", "statement_hex"),
        (core["destination_write_statements"], "span", "statement_hex"),
        (core["return_statements"], "span", "statement_hex"),
        (core["helper_bodies"].values(), "span", "body_hex"),
        (core["helper_call_statements"].values(), "span", "statement_hex"),
    ):
        for row in rows:
            start, end = row[span_field]
            source[start:end] = bytes.fromhex(row[hex_field])
    live_core = deepcopy(core)
    live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    holdfast_readiness.verify_packet_guard_source(live_core, bytes(source))
    for name, pos in ((checksum, 9943), (copy, 12574)):
        source[pos] ^= 1
        live_core["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
        _expect_readiness_error(f"packet helper {name} bytes differ", lambda: holdfast_readiness.verify_packet_guard_source(
            live_core, bytes(source)), "changed helper bytes with recomputed source digest")
        source[pos] ^= 1


def _authored_body_and_declaration_controls() -> None:
    path = HOLDFAST_FIXTURES / "q25ba-8cb76e0-20261206" / "packet-source-core.json"
    prior = json.loads(path.read_bytes())
    audit = deepcopy(prior)
    core, rocq = audit["core"], audit["rocq"]

    def window(start: int, raw: bytes, key: str) -> dict[str, Any]:
        return {"span": [start, start + len(raw)], key: raw.hex()}

    # Reconstruct the exact committed body using the already retained guard,
    # initializer, write, call and return fragments, including formatting gaps.
    start, end = 11795, 12705
    body = bytearray(b" " * (end - start))
    body[:2], body[-2:] = b"{\n", b"\n}"
    for rows, span_field, hex_field in (
        (core["guard_headers"], "header_span", "header_hex"),
        (core["guard_input_bindings"].values(), "statement_span", "statement_hex"),
        (core["destination_write_statements"], "span", "statement_hex"),
        (core["return_statements"], "span", "statement_hex"),
        (core["helper_call_statements"].values(), "span", "statement_hex"),
    ):
        for row in rows:
            lo, hi = row[span_field]
            body[lo - start:hi - start] = bytes.fromhex(row[hex_field])
            body[hi - start] = 10
    for header in core["guard_headers"]:
        after = header["header_span"][1] - start
        body[after:after + 2] = b"{\n"
    for path_row in core["return_paths"][:-1]:
        # Guard blocks end with a newline and a four-space closing brace.
        after = path_row["span"][1] - start
        body[after:after + 7] = b"\n    }\n"
    core["validator_body"] = window(start, bytes(body), "body_hex")
    core["declaration_headers"] = {
        "ValidationError": window(171, b"public union ValidationError\n{\n    FramingShort;\n"
                                  b"    BadMagicOrFlags;\n    LengthOutOfBounds;\n    ChecksumRejected;\n}", "header_hex"),
        "ValidatedPacket": window(289, b"public record ValidatedPacket<region 'dst>(\n    usize CopiedBytes,\n"
                                   b"    in<'dst> Span<byte> PayloadView);", "header_hex"),
        "CopyPacketToDst": window(9250, b"private Unit CopyPacketToDst(ref Span<byte> dst, in Span<byte> pkt, "
                                   b"usize payloadLen)\n    ", "header_hex"),
        "ComputePacketChecksum": window(9766, b"private u8 ComputePacketChecksum(in Span<byte> pkt, u8 rawLen, "
                                         b"usize payloadLen)\n    ", "header_hex"),
        "PrepareAndValidatePacket": window(10125, b"public Result<ValidatedPacket<'dst>, ValidationError> "
                                            b"PrepareAndValidatePacket<region 'dst>(\n    ref<'dst> Span<byte> dst,\n"
                                            b"    in Span<byte> pkt)\n    ~> writes(dst), reads(pkt)\n    ", "header_hex"),
    }
    rocq["validator_body_syntax_theorems"] = ["binding_parses_authored_validator_body"]
    rocq["declaration_syntax_theorems"] = ["binding_parses_packet_declarations"]
    rocq["unit_sha256"].update({
        "packet_authored_core.v": "6d5c566a26f0ad5426cf3aae4ed51b7efaf960e9f578d27bd2d5d0295a9d72d8",
        "PacketAuthoredBinding.v": "d2329398cb124cde200a5620178f5f3e3e8c4da614a10b531f1ee693c3e99fa8",
    })
    rocq["binding_sha256"] = rocq["unit_sha256"]["PacketAuthoredBinding.v"]
    verify = holdfast_readiness.verify_packet_guard_proof
    old = "8cb76e0c6328f3eed1d7ce79494fdd262656a201"
    current = "d52b107d1c88472550222fc8b609388a6b385e6a"
    verify(prior["core"], prior["rocq"], old)
    verify(core, rocq, current)
    _expect_readiness_error("unaudited body or declaration", lambda: verify(core, rocq, old), "historical overclaim")
    for label, pattern, mutate in (
        ("missing complete body", "packet validator body", lambda c, r: c.pop("validator_body")),
        ("changed complete body", "frozen validator", lambda c, r: c["validator_body"].update(body_hex="00")),
        ("omitted declaration", "all five", lambda c, r: c["declaration_headers"].pop("ValidationError")),
        ("changed declaration", "frozen validator", lambda c, r: c["declaration_headers"]["ValidatedPacket"].update(header_hex="00")),
        ("omitted body equation", "audited parser equation", lambda c, r: r.pop("validator_body_syntax_theorems")),
        ("omitted declaration equation", "audited parser equation", lambda c, r: r.pop("declaration_syntax_theorems")),
        ("substituted binding", "reviewed byte parser", lambda c, r: r.update(binding_sha256=prior["rocq"]["binding_sha256"])),
    ):
        candidate_core, candidate_rocq = deepcopy(core), deepcopy(rocq)
        mutate(candidate_core, candidate_rocq)
        _expect_readiness_error(pattern, lambda c=candidate_core, r=candidate_rocq: verify(c, r, current), label)

    source = bytearray(end)
    source[start:end] = body
    for rows, byte_field in ((core["helper_bodies"].values(), "body_hex"),
                             (core["declaration_headers"].values(), "header_hex")):
        for row in rows:
            lo, hi = row["span"]
            source[lo:hi] = bytes.fromhex(row[byte_field])
    bound = deepcopy(core)
    bound["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    holdfast_readiness.verify_packet_guard_source(bound, bytes(source))
    for pos, label in ((start, "validator body"), (171, "declaration ValidationError")):
        source[pos] ^= 1
        bound["source_package"]["source_sha256"] = hashlib.sha256(source).hexdigest()
        _expect_readiness_error(label, lambda: holdfast_readiness.verify_packet_guard_source(bound, bytes(source)),
                                "changed authored source with refreshed source digest")
        source[pos] ^= 1


def _packet_contract_refusals() -> None:
    directory = HOLDFAST_FIXTURES / "q25ba-3726f1b-20261212"
    report = json.loads((directory / "packet-source-core.json").read_bytes())
    core, rocq = report["core"], report["rocq"]
    verify = holdfast_readiness.verify_packet_guard_proof
    revision = "3726f1b98f2be40389de8f2dc80adc58c85796f0"
    verify(core, rocq, revision)
    _expect_readiness_error("unaudited contract syntax", lambda: verify(
        core, rocq, holdfast_readiness._PACKET_BODY_SYNTAX_REVISION,
    ), "historical contract overclaim")
    for label, pattern, mutate in (
        ("missing contract", "both helpers", lambda c, r: c["contract_blocks"].pop("ComputePacketChecksum")),
        ("gap", "signature-to-body", lambda c, r: c["contract_blocks"]["CopyPacketToDst"]["span"].__setitem__(0, 1)),
        ("replaced postconditions", "contract bytes", lambda c, r: c["contract_blocks"]["PrepareAndValidatePacket"].update(
            contract_hex=c["contract_blocks"]["CopyPacketToDst"]["contract_hex"])),
        ("omitted guard consequence", "helper requirement", lambda c, r: r["contract_syntax_theorems"].pop()),
        ("old parser", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(holdfast_readiness._PACKET_BODY_UNITS)),
    ):
        changed, audit = deepcopy(core), deepcopy(rocq)
        mutate(changed, audit)
        _expect_readiness_error(pattern, lambda c=changed, r=audit: verify(c, r, revision), label)
    source = bytearray(core["validator_body"]["span"][1])
    for block in core["contract_blocks"].values():
        lo, hi = block["span"]
        source[lo:hi] = bytes.fromhex(block["contract_hex"])
    holdfast_readiness._verify_contract_blocks(core, source=bytes(source))
    source[source.index(b"SpecPacketOutcome")] ^= 1
    _expect_readiness_error("committed source window", lambda: holdfast_readiness._verify_contract_blocks(
        core, source=bytes(source),
    ), "changed specification reference with unchanged body")


def _packet_file_refusals() -> None:
    directory = ROOT / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-ad7cbdb-20261212"
    handoff = json.loads(gzip.decompress((directory / "verifiedos-handoff.json.gz").read_bytes()))
    revision = handoff["git_revision"]
    verify = holdfast_readiness.verify_packet_guard_proof
    coverage = handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
    core, rocq = coverage["core"], coverage["rocq"]
    verify(core, rocq, revision)
    _expect_readiness_error("unaudited file", lambda: verify(
        core, rocq, holdfast_handoff_census.CONTRACT_REVISION,
    ), "historical packet file overclaim")
    for label, pattern, change in (
        ("missing file", "packet file", lambda c, r: c.pop("packet_file")),
        ("missing last declaration", "ordered source", lambda c, r: c["packet_file"]["declarations"].pop()),
        ("renamed outcome", "ordered source", lambda c, r: c["packet_file"]["declarations"][19].update(name="Valid")),
        ("shifted interval", "ordered source", lambda c, r: c["packet_file"]["declarations"][1].update(span=[0, 1])),
        ("reordered inventory", "ordered source", lambda c, r: c["packet_file"]["declarations"].reverse()),
        ("noncanonical hex", "canonical", lambda c, r: c["packet_file"].update(source_hex=" 00")),
        ("changed header comment", "source package", lambda c, r: c["packet_file"].update(
            source_hex="00" + c["packet_file"]["source_hex"][2:])),
        ("missing caller", "package_theorems", lambda c, r: r["package_theorems"].remove("binding_caller_restoration")),
        ("wrong outcome proof", "outcome_theorems", lambda c, r: r["outcome_theorems"].reverse()),
        ("old binding", "reviewed byte parser", lambda c, r: r["unit_sha256"].update(holdfast_readiness._PACKET_CONTRACT_UNITS)),
    ):
        changed, audit = deepcopy(core), deepcopy(rocq)
        change(changed, audit)
        _expect_readiness_error(pattern, lambda c=changed, r=audit: verify(c, r, revision), label)
    for unit in ("packet_package_syntax.v", "packet_outcome_syntax.v", "sync_core.v", "packet_caller.v"):
        altered = deepcopy(coverage)
        altered["rocq"]["unit_sha256"][unit] = "0" * 64
        _expect_readiness_error("proof-unit digest", lambda subject=altered: holdfast_readiness._verify_packet_composed(
            subject, handoff["source_closure"], revision=revision, required=True,
        ), unit)


def _portable_first_slice() -> None:
    def sha(value: bytes) -> str:
        return hashlib.sha256(value).hexdigest()

    program = {"name": "first_slice", "source_sha256": sha(b"C"), "preprocessed_sha256": sha(b"preprocessed")}
    programs = [program]
    packet = {
        "lowered_c_sha256": sha(b"C"),
        "compcert_sail": {"programs": programs, "clight_sha256": sha(b"Clight"), "asm_sha256": sha(b"assembly")},
    }
    artifacts = {
        "first_slice.c": b"C", "first_slice/first_slice.i": b"preprocessed",
        "first_slice/first_slice.light.c": b"Clight", "first_slice/first_slice.s": b"assembly",
    }
    expected = holdfast_readiness._first_slice_artifacts(packet)
    ensure(expected.keys() == artifacts.keys(), "incomplete compiler artifact inventory")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "first_slice").mkdir()
        for name, raw in artifacts.items():
            (directory / name).write_bytes(raw)

        def check() -> None:
            holdfast_readiness._verify_first_slice_artifacts(directory, expected)

        check()
        for name, raw in artifacts.items():
            (directory / name).write_bytes(raw + b"!")
            _expect_readiness_error("portable packet artifact", check, name)
            (directory / name).write_bytes(raw)
    programs.append(program)
    _expect_readiness_error("one compiled first_slice", lambda: holdfast_readiness._first_slice_artifacts(packet),
                            "ambiguous compiled packet")


def _packet_reconstruction_refusals() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    directory = ROOT / holdfast_pin.EVIDENCE_REL / Path(pin["replays"]["q25ba"]["path"]).parent
    handoff = json.loads(gzip.decompress((directory / "verifiedos-handoff.json.gz").read_bytes()))
    revision = handoff["git_revision"]
    original = handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
    if not holdfast_handoff_census.requires_packet_reconstruction(revision):
        _expect_readiness_error("reviewed byte parser", lambda: holdfast_readiness.verify_packet_guard_proof(
            original["core"], original["rocq"], "d" * 40,
        ), "previous file proof substituted for the reconstructed packet")
        return

    def verify(candidate: dict[str, Any]) -> None:
        handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"] = candidate
        handoff["manifest_sha256"] = holdfast_readiness.canonical_handoff_digest(handoff)
        holdfast_readiness.verify_handoff_payload(handoff, expected_revision=revision)

    verify(original)
    if holdfast_handoff_census.requires_packet_schedule(revision):
        for field, theorem in (
            ("package_theorems", "binding_successive_packets"),
            ("reconstruction_theorems", "PacketResources.Stream.prefix_independence"),
            ("reconstruction_theorems", "PacketResources.Stream.successive_packets"),
            ("reconstruction_theorems", "PacketResources.Stream.stream_controls"),
        ):
            altered = deepcopy(original)
            altered["rocq"][field].remove(theorem)
            _expect_readiness_error(field, lambda candidate=altered: verify(candidate), theorem)
        altered = deepcopy(original)
        previous = holdfast_readiness._PACKET_STORED_BINDING
        altered["rocq"]["binding_sha256"] = altered["rocq"]["unit_sha256"]["PacketAuthoredBinding.v"] = previous
        _expect_readiness_error("reviewed byte parser", lambda: verify(altered), "pre-stream binding")
    if holdfast_handoff_census.requires_clight(revision):
        for field, theorem in (
            ("package_theorems", "binding_erased_resources"),
            ("reconstruction_theorems", "PacketResources.span_resources"),
        ):
            altered = deepcopy(original)
            altered["rocq"][field].remove(theorem)
            _expect_readiness_error(field, lambda candidate=altered: verify(candidate), theorem)
    for field in ("erased_theorems", "theorems", "contract_equalities", "contract_witnesses"):
        altered = deepcopy(original)
        altered["module_erasure"][field].pop()
        _expect_readiness_error("module erasure", lambda candidate=altered: verify(candidate), field)
    for field in ("package_theorems", "reconstruction_theorems", "guard_site_theorems"):
        altered = deepcopy(original)
        altered["rocq"][field].reverse()
        _expect_readiness_error(field, lambda candidate=altered: verify(candidate), field)
    for label, pattern, mutate in (
        ("omitted erasure", "module erasure", lambda c: c.pop("module_erasure")),
        ("contract digest", "module erasure", lambda c: c["module_erasure"].update(contract_statements_sha256="0" * 64)),
        ("shared prelude", "inline proof", lambda c: c["pure_inline_proof_neighbor"]["unit_sha256"].update(
            {"HoldFastPrelude.v": "f" * 64})),
        ("law unit", "proof-unit digest", lambda c: c["rocq"]["unit_sha256"].update({"packet_laws.v": "f" * 64})),
        ("theorem spans", "theorem erasure", lambda c: c["core"]["module_proof_blocks"].pop()),
        ("replaced C", "packet C bytes", lambda c: c["core"].update(lowered_c_hex="00")),
        ("reused occurrence", "projected addition", lambda c: c["core"]["guarded_usize_add_sites"][2].update(
            c_span=c["core"]["guarded_usize_add_sites"][1]["c_span"])),
        ("wrong operands", "projected addition", lambda c: c["core"]["guarded_usize_add_sites"][0]["operand_spans"].reverse()),
        ("missing word", "projected addition", lambda c: c["core"]["guarded_usize_add_sites"][0]["guard_theorems"].pop()),
    ):
        altered = deepcopy(original)
        mutate(altered)
        _expect_readiness_error(pattern, lambda candidate=altered: verify(candidate), label)


def _packet_stored_result_refusals() -> None:
    directory = HOLDFAST_FIXTURES / "q25ba-e817759-20261220"
    original = json.loads(read_record(directory / "packet-source-core.json"))
    current = deepcopy(original)
    rocq = current["rocq"]
    units = rocq["unit_sha256"]
    closure = holdfast_handoff_census.REJECTION_SOURCES
    revision = holdfast_handoff_census.REJECTION_REVISION
    for name in ("packet_entry_exclusion.v", "packet_entry_bridge.v", "packet_guarded_resources.v", "packet_result_storage.v"):
        units[name] = closure[f"tools/rocq/{name}"]
    units["PacketAuthoredBinding.v"] = rocq["binding_sha256"] = holdfast_readiness._PACKET_STORED_BINDING
    for field, names in holdfast_readiness._PACKET_STORED_THEOREMS.items():
        rocq[field] = list(names)

    def verify(candidate: dict[str, Any]) -> None:
        holdfast_readiness._verify_packet_composed(candidate, closure, revision=revision, required=True)
        holdfast_readiness.verify_packet_guard_proof(candidate["core"], candidate["rocq"], revision)

    verify(current)
    _expect_readiness_error("proof-unit inventory", lambda: verify(original), "previous source proof")
    _expect_readiness_error("reviewed byte parser", lambda: holdfast_readiness.verify_packet_guard_proof(
        current["core"], rocq, holdfast_handoff_census.HEADER_REVISION,
    ), "historical packet proof claims guarded storage")
    for field, theorem in (
        ("package_theorems", "binding_entry_scenarios"),
        ("package_theorems", "binding_guarded_resources"),
        ("package_theorems", "binding_stored_result"),
        ("reconstruction_theorems", "PacketGuardedResources.metadata_frame"),
        ("reconstruction_theorems", "PacketResultStorage.publication_frame"),
        ("reconstruction_theorems", "PacketResultStorage.read_view_descriptor"),
    ):
        altered = deepcopy(current)
        altered["rocq"][field].remove(theorem)
        _expect_readiness_error(field, lambda candidate=altered: verify(candidate), theorem)
    for unit in ("packet_entry_bridge.v", "packet_guarded_resources.v", "packet_result_storage.v"):
        altered = deepcopy(current)
        altered["rocq"]["unit_sha256"][unit] = "0" * 64
        _expect_readiness_error("proof-unit digest", lambda candidate=altered: verify(candidate), unit)
    previous = original["rocq"]["binding_sha256"]
    rocq["binding_sha256"] = units["PacketAuthoredBinding.v"] = previous
    _expect_readiness_error("reviewed byte parser", lambda: verify(current), "previous binding and refreshed unit list")


def _frontend_lowering_refusals() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    directory = evidence / "holdfast-q25ba-ad7cbdb-20261212"
    frontend = json.loads(read_record(directory / "frontend.json"))
    producer = json.loads(read_record(directory / "comparison.json"))["live_producers"]["Q25at"]
    handoff = json.loads(gzip.decompress((directory / "verifiedos-handoff.json.gz").read_bytes()))
    packet = json.loads(gzip.decompress((directory / "qualification.json.gz").read_bytes()))
    copy = json.loads(read_record(HOLDFAST_FIXTURES / "q25bb-ad7cbdb-20261212/holdfast-qualification.json"))
    result = holdfast_frontend.verify(frontend, producer, handoff, packet, copy)
    ensure(result["packet"] == {"guarded_additions": 3, "guard_theorems": 6, "loan_exits": 5, "erased_declarations": 25},
           "incomplete source and return coverage")
    ensure(result["copy_guarded_operations"] == 19 and result["whole_frontend_correspondence"] is False
           and result["production_admission"] is False and result["individual_example_proofs_replayed"] is False,
           "the bounded trial has the wrong scope")

    def changed_loan(report: dict[str, Any], live: dict[str, Any]) -> None:
        for receipt in (report, live):
            loans = receipt["packet_source_core"]["core"]["loan_disposal_summary"]
            loans[-1]["dst_restored_on_err"] = True

    def changed_limit(report: dict[str, Any], live: dict[str, Any]) -> None:
        for receipt in (report, live):
            receipt["packet_source_core"]["core"]["checksum_program"]["limit"] = 4.0

    for pattern, change in (
        ("frontend laws", lambda f, p, h, a, b: f["theorems"].pop()),
        ("frontend refusals", lambda f, p, h, a, b: f["negative_controls"].pop()),
        ("example proof scope", lambda f, p, h, a, b: f["examples"][0].update(rocq_verified=True)),
        ("erased packet", lambda f, p, h, a, b: f["examples"][0]["erased_proof_sites"].pop()),
        ("executable signatures", lambda f, p, h, a, b: a["executable_signatures"].pop()),
        ("helper resolution", lambda f, p, h, a, b: a["resolved_calls"][0].update(callee_span=[0, 1])),
        ("guard theorem", lambda f, p, h, a, b: a["partial_word_guards"][0]["guard_theorems"].pop()),
        ("frontend addition", lambda f, p, h, a, b: f["examples"][0]["partial_word_guards"][0].update(guard_proved=1)),
        ("addition operand", lambda f, p, h, a, b: next(
            op for op in a["integer_arithmetic_and_literals"] if op["operation"] == "+"
        ).update(c_expression="(4UL - i)")),
        ("loan restoration", lambda f, p, h, a, b: changed_loan(p, h)),
        ("checksum proof count", lambda f, p, h, a, b: changed_limit(p, h)),
        ("return authority", lambda f, p, h, a, b: a["packet_return_paths"][-1].update(observed_inputs=["pkt"])),
        ("copy guarded", lambda f, p, h, a, b: f["examples"][1]["partial_word_guards"].pop()),
        ("copy primitive", lambda f, p, h, a, b: next(
            op for op in b["operation_receipts"] if op["holdfast_op"] == "u32.CheckedShiftRight"
        ).update(c_symbol="holdfast_sync_shiftright_u32")),
        ("native optimized", lambda f, p, h, a, b: f["partial_word_fixture"]["execution"]["optimizations"].pop("-O2")),
        ("target execution", lambda f, p, h, a, b: f["equivalence_pairs"][1]["execution"]["compcert_sail"].update(
            exit_code=False)),
    ):
        altered = deepcopy((frontend, producer, handoff, packet, copy))
        f, p, h, a, b = altered
        change(f, p, h["local_producers"]["Q25at"]["live_check"], a["lowering_provenance"],
               b["source_example"]["lowered_receipt"])
        try:
            holdfast_frontend.verify(*altered)
        except ValueError as error:
            ensure(pattern in str(error), f"expected {pattern}: {error}")
        else:
            raise AssertionError(f"accepted altered {pattern}")


def _deployment_dependency_refusals() -> None:
    directory = HOLDFAST_FIXTURES / "q25ba-3726f1b-20261212"
    packet = json.loads(gzip.decompress((directory / "qualification.json.gz").read_bytes()))
    handoff = json.loads(gzip.decompress((directory / "verifiedos-handoff.json.gz").read_bytes()))
    verification = json.loads(read_record(directory / "handoff-verify.json"))
    copy = json.loads(read_record(HOLDFAST_FIXTURES / "q25bb-3726f1b-20261212/holdfast-qualification.json"))
    verify = holdfast_readiness._deployment_dependencies
    ensure(verify(handoff, verification, packet, copy) == handoff["blocking_dependencies"], "deployment producer join")
    for label, pattern, mutate in (
        ("missing concrete core", "deployment dependencies", lambda h, v: h["blocking_dependencies"].pop("Q25as")),
        ("omitted copy installation", "deployment dependencies", lambda h, v: h["blocking_dependencies"].update(
            {"M7.1": packet["inventory"]["blocking_dependencies"]["M7.1"]})),
        ("false admission", "verified deployment claims", lambda h, v: v["deployed_claims"]["Q25bb"].update(
            copy_service_exact_image_admission=True)),
        ("renamed packet obligation", "claim inventory", lambda h, v: h["deployed_claims"]["Q25ba"]["descriptions"].update(
            packet_functional_result="different evidence")),
    ):
        altered, receipt = deepcopy(handoff), deepcopy(verification)
        mutate(altered, receipt)
        _expect_readiness_error(pattern, lambda h=altered, v=receipt: verify(h, v, packet, copy), label)


def _copy_live_id_refusals() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    q25ba = evidence / "holdfast-q25ba-7281618-20261205"
    q25bb = HOLDFAST_FIXTURES / "q25bb-7281618-20261205"
    handoff = json.loads(gzip.decompress((q25ba / "verifiedos-handoff.json.gz").read_bytes()))
    qual = json.loads(read_record(q25bb / "holdfast-qualification.json"))
    comparison = json.loads(read_record(q25bb / "comparison.json"))

    def verify(
        source_handoff: dict[str, Any], qualification: dict[str, Any], comp: dict[str, Any],
    ) -> dict[str, Any] | None:
        # Recompute the enclosing qualification digest: inventory checks must be
        # independent of a self-consistent rewritten comparison.
        sha = hashlib.sha256(json.dumps(qualification, sort_keys=True).encode("utf-8")).hexdigest()
        summary = comp["holdfast_local_qualification"]
        summary["receipt_sha256"] = sha
        summary["live_id_binding"] = qualification["source_example"].get("live_id_binding")
        return holdfast_readiness._verify_copy_live_id(source_handoff, qualification, comp, sha, required=True)

    valid = verify(handoff, qual, deepcopy(comparison))
    ensure(valid is not None and valid["laws"] == 15 and valid["footprint_controls"] == 7,
           "checked live-ID source binding missing")
    for label, match, mutate in (
        ("omitted law", "proof inventory", lambda q: q["rocq_laws_theorems"].pop(2)),
        ("new axiom", "proof inventory", lambda q: q.update(rocq_laws_axioms=["unexpected"])),
        ("wrong source", "source binding", lambda q: q["source_example"].update(source_sha256="f" * 64)),
        ("missing binding", "copy live-ID binding", lambda q: q["source_example"].pop("live_id_binding")),
        ("wrong binding theorem", "proof inventory", lambda q: q["source_example"]["live_id_binding"]["theorems"].pop()),
        ("substituted binding digest", "generated proof digest",
         lambda q: q["source_example"]["live_id_binding"].update(binding_sha256="f" * 64)),
        ("wrong law closure", "source binding",
         lambda q: q["source_example"]["live_id_binding"].update(laws_sha256="f" * 64)),
        ("omitted footprint control", "control inventory",
         lambda q: q["revised_adapter_target_replay"]["footprint_controls"]["negative_controls"].pop(
             "scan_only_oldest_live_id")),
        ("invalid refusal result", "did not catch",
         lambda q: q["revised_adapter_target_replay"]["footprint_controls"]["negative_controls"][
             "scan_all_physical_slots"].update(observed_o2=0)),
        ("installed claim", "control inventory",
         lambda q: q["revised_adapter_target_replay"].update(installed_admission_claimed=True)),
    ):
        bad = deepcopy(qual)
        mutate(bad)
        _expect_readiness_error(match, lambda candidate=bad: verify(handoff, candidate, deepcopy(comparison)), label)

    omitted = deepcopy(handoff)
    omitted["source_closure"].pop("tools/toolchain/copy_live_id_binding.py")
    _expect_readiness_error("copy live-ID producer", lambda: verify(omitted, qual, deepcopy(comparison)),
                            "omitted producer from committed source closure")


def cases() -> list[Case]:
    return [
        Case("holdfast-readiness-protected-report-field-types", _protected_report_field_types),
        Case("holdfast-readiness-live-pin-passes", _live_pin_readiness_passes),
        Case("holdfast-readiness-development-client-bindings", _development_client_bindings),
        Case("holdfast-readiness-packet-entry-target-identities", _packet_entry_target_identities),
        Case("holdfast-readiness-copy-live-id-refusals", _copy_live_id_refusals),
        Case("holdfast-readiness-tampered-handoff-refused", _refuses_tampered_handoff_manifest_digest),
        Case("holdfast-readiness-rehashed-pilot-change-refused", _refuses_incomplete_pilot_review),
        Case("holdfast-readiness-cross-bundle-ccomp-mismatch-refused", _refuses_cross_bundle_compiler_mismatch),
        Case("holdfast-readiness-rehashed-copy-target-evidence-refused", _refuses_rehashed_copy_target_evidence),
        Case("holdfast-readiness-copy-fixed-development-join-refusals", _copy_fixed_development_join_refusals),
        Case("holdfast-readiness-live-profile-drift-refused", _refuses_live_profile_drift),
        Case("holdfast-readiness-premature-claim-refused", _refuses_premature_deployed_claim_or_acceptance),
        Case("holdfast-readiness-reused-bundles-follow-reused-from", _reused_q25ba_q25bb_bundles_follow_reused_from),
        Case("holdfast-readiness-tampered-audit-receipts-refused", _refuses_tampered_readiness_audit_receipts),
        Case("holdfast-readiness-source-core-coverage-bound", _source_core_coverage_matches_retained_reports),
        Case("holdfast-readiness-guarded-packet-result", _packet_stored_result_refusals),
        Case("holdfast-readiness-header-source-core-refusals", _header_source_core_refusals),
        Case("holdfast-readiness-span-source-core-refusals", _span_source_core_refusals),
        Case("holdfast-readiness-composed-packet-metadata-refusals", _composed_packet_metadata_refusals),
        Case("holdfast-readiness-kernel-erasure-receipt-controls", _kernel_erasure_receipt_controls),
        Case("holdfast-readiness-authored-guard-predicate-controls", _authored_guard_predicate_controls),
        Case("holdfast-readiness-authored-guard-input-controls", _authored_guard_input_controls),
        Case("holdfast-readiness-authored-destination-write-controls", _authored_destination_write_controls),
        Case("holdfast-readiness-authored-return-controls", _authored_return_controls),
        Case("holdfast-readiness-authored-helper-controls", _authored_helper_controls),
        Case("holdfast-readiness-authored-body-declaration-controls", _authored_body_and_declaration_controls),
        Case("holdfast-readiness-packet-contract-refusals", _packet_contract_refusals),
        Case("holdfast-readiness-packet-file-refusals", _packet_file_refusals),
        Case("holdfast-readiness-portable-first-slice", _portable_first_slice),
        Case("holdfast-readiness-packet-reconstruction-refusals", _packet_reconstruction_refusals),
        Case("holdfast-readiness-frontend-lowering-refusals", _frontend_lowering_refusals),
        Case("holdfast-readiness-deployment-dependency-refusals", _deployment_dependency_refusals),
        Case("holdfast-readiness-portable-bundle-positive-and-refusals", _portable_bundle_positive_and_tamper_refusals),
    ]
