# SPDX-License-Identifier: Apache-2.0
"""Offline Q35 receipt joins and controls that recompute the active outer digest."""

import json
import shutil
import tempfile
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ci import sail_emitter_qualification as emitter
from tests.harness import Case, ensure
from tests.retained import copy_records
from vos import holdfast_handoff_census, holdfast_pin, holdfast_q35, q35d, receipts
from vos.corpus import find_root
from vos.retained_evidence import read_record

ROOT = find_root()
INDEPENDENT_CASES = True


def _verify(root: Path, pin: dict[str, Any]) -> dict[str, Any]:
    return holdfast_q35.verify_active_q35(
        root, pin, profile_sha256=receipts.digest(root / "model/config/verifiedos.json"),
    )


def retained_q35() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    result = _verify(ROOT, pin)
    ensure(result["production_qualified"] is False and result["proof_replayed"] is False
           and result["native_tools_replayed"] is False, "receipt cannot establish qualification")
    private = result["historical_private_replay"]
    ensure(private["closed_declaration_count"] == 1079
           and len(private["recursive_kernel_axioms"]) == 31
           and len(private["kernel_targets"]) == 2, "historical closure changed")
    ensure(len(result["producer_contracts"]) == 9, "incorrect producer inventory")
    ensure(sum(result["focused_check_cases"].values()) >= 29, "missing focused checks")
    ensure(result["f480_classification_landed"] is True, "named FP axioms receive their landed classification")
    ensure(result["pending_production_machine_inputs"] == ["Q35p-ii", "Q35b-ii"],
           "production inputs remain pending")
    emission = result["emitter"]
    current = pin["revision"] not in (holdfast_q35._PRE_BF16_REVISION, holdfast_q35._BF16_HANDOFF_REVISION,
                                      holdfast_q35._VECTOR_HANDOFF_REVISION, holdfast_q35._COFIX_HANDOFF_REVISION)
    ensure(emission["handoff_preflight_matches_live"] is current
           and emission["current_sequential_pair"]["manifest_sha256"] == holdfast_q35._CURRENT_PAIR_SHA
           and (emission["handoff_model_inputs"] == emission["current_model_inputs"]) is current
           and emission["stage0_preflight_matches_live"] is False,
           "the historical model received current replay credit")
    reduction = result["historical_q35d_stage0"]
    ensure(reduction["holdfast_revision"] == "d52b107d1c88472550222fc8b609388a6b385e6a"
           and reduction["function_contracts_proved"] is reduction["production_qualification"] is False
           and reduction["signed_image_bytes_independently_matched"] is False, "incorrect Stage 0 scope")
    ensure([(case["case"], case["x10"]) for case in reduction["cases"]]
           == [("overlap", 0), ("touching", 1), ("separated", 1)]
           and reduction["refusal_controls"] == ["NoPMA", "ShortText", "NoOffset", "DropStackTag"],
           "incomplete Stage 0 observation inventory")


def handoff_source_rename() -> None:
    retained = ROOT / holdfast_pin.EVIDENCE_REL / "holdfast-q35-ad7cbdb-20261212"
    previous = json.loads(read_record(retained / "report.json"))
    current = deepcopy(previous)
    record = current["holdfast"]
    old_revision, revision = record["revision"], "a" * 40
    record.update(revision=revision, previous_revision=old_revision)
    for entry in record["producer_contracts"].values():
        entry.update(before_sha256=entry["after_sha256"], non_contract_changed=False)
    files = {
        name: dict.fromkeys(("before", "after"), record["consumer_files"][name]["after"])
        for name in holdfast_pin.q35_source_producers(old_revision)
    }
    old_name = "tools/toolchain/verifiedos_handoff.py"
    new_name = "tools/toolchain/freehold_handoff.py"
    files[old_name]["after"] = None
    files[new_name] = {"before": None, "after": "e" * 40}
    record.update(consumer_files=files, changed_producer_files=sorted([old_name, new_name]))
    holdfast_q35._continuity(current, previous, previous, revision, old_revision)
    files[old_name]["before"] = "0" * 40
    try:
        holdfast_q35._continuity(current, previous, previous, revision, old_revision)
    except holdfast_q35.Q35ReceiptError as exc:
        ensure("source continuity" in str(exc), str(exc))
    else:
        raise AssertionError("renamed producer accepted a substituted prior object")


def _copy(root: Path, relative: Path | str) -> None:
    src, dst = ROOT / relative, root / relative
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir() and Path(relative).is_relative_to(holdfast_pin.EVIDENCE_REL):
        copy_records(src, dst)
    elif src.is_dir():
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    else:
        shutil.copy2(src, dst)


def _fixture(root: Path, pin: dict[str, Any]) -> Path:
    evidence = Path(holdfast_pin.EVIDENCE_REL)
    # Copy only the retained evidence and live inputs consulted by the reader.
    for relative in (
        "tools/vos", "tools/sail-tag-outcomes", "tools/sail-source.json",
        "tools/cheriasm", "tools/cheriasm-pin.json", "tools/generated/dialect-table.json",
        "tools/opam/sail.lock", "tools/opam/rocq.lock", "tools/opam/sail-support-qualification.json",
        "model/config/verifiedos.json", "model/model", "model/handwritten_support/riscv_extras.v",
        q35d.KERNEL, q35d.ORACLE, q35d.TEMPLATE,
        "docs/requirements-register.md",
        emitter.SCOPED, emitter.BUILD_INPUT, emitter.REPLAY, emitter.FROZEN, emitter.REFRESH,
        *(evidence / name for name in (
            "holdfast-q35-db9179c-20261202", "holdfast-q35-9cdf5ce-20261129",
            holdfast_q35._PAIR, holdfast_q35._BF16_PAIR, holdfast_q35._VECTOR_PAIR,
            holdfast_q35._IO_PAIR, holdfast_q35._CURRENT_PAIR,
            "q35-holdfast-canonical-20261124",
            "q35p-canonical-callers-20261125", "q35p-canonical-tag-effects-20261127",
            "holdfast-q35-d52b107-20261206", q35d.CANONICAL, q35d.ENTRY, holdfast_q35._RETURNS,
        )),
    ):
        _copy(root, relative)
    active = evidence / str(pin["replays"]["q35"]["path"])
    for kind in ("q35", "q25ba"):
        previous = next(item for item in pin["historical_replays"]
                        if item["kind"] == kind and item["revision"] == pin["previous_revision"])
        for entry in (pin["replays"][kind], previous):
            relative = (evidence / entry["path"]).parent
            if not (root / relative).is_dir():
                _copy(root, relative)
    return root / active


def _report_variant(
    root: Path, pin: dict[str, Any], manifest_path: Path, mutate: Callable[[dict[str, Any]], object],
    diagnostic: str,
) -> None:
    report_path = manifest_path.with_name("report.json")
    original_report = report_path.read_bytes()
    original_manifest = manifest_path.read_bytes()
    report = json.loads(original_report)
    manifest = json.loads(original_manifest)
    mutate(report)
    replacement = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest["files"]["report.json"].update(
        bytes=len(replacement), sha256=receipts.digest_bytes(replacement),
    )
    rewritten = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    variant = deepcopy(pin)
    variant["replays"]["q35"]["sha256"] = receipts.digest_bytes(rewritten)
    try:
        report_path.write_bytes(replacement)
        manifest_path.write_bytes(rewritten)
        _refuses(root, variant, diagnostic)
    finally:
        report_path.write_bytes(original_report)
        manifest_path.write_bytes(original_manifest)


def _refuses(root: Path, pin: dict[str, Any], diagnostic: str) -> None:
    try:
        _verify(root, pin)
    except holdfast_q35.Q35ReceiptError as exc:
        ensure(diagnostic in str(exc), f"incorrect refusal: {exc}")
    else:
        raise AssertionError(f"accepted changed Q35 input: {diagnostic}")


def _invert_example_change(report: dict[str, Any]) -> None:
    """Keep the Git producer list internally consistent while contradicting the packet handoffs."""
    owners = report["holdfast"]
    changed = set(owners["changed_producer_files"])
    name = "examples/first_slice.hf"
    example = owners["consumer_files"][name]
    example["after"] = example["before"] if name in changed else "f" * 40
    owners["changed_producer_files"] = sorted(changed ^ {name})


def recomputed_manifest_controls() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    with tempfile.TemporaryDirectory(prefix="vos-holdfast-q35-") as temp:
        root = Path(temp)
        manifest = _fixture(root, pin)
        changes = _verify(root, pin)["packet_source_changes"]
        if changes and changes["status"] == "matched":
            _report_variant(root, pin, manifest, lambda report: report["holdfast"]["consumer_files"].update(
                {"unreported.py": {"before": None, "after": "f" * 40}}), "consumer paths differ")
            _report_variant(root, pin, manifest, _invert_example_change, "consumer change differs")
        for mutate, message in (
            (lambda report: report["private_replay"].update(closed_declaration_count=1078),
             "private replay inventory"),
            (lambda report: report["private_replay"]["recursive_kernel_axioms"].__setitem__(0, "other.axiom"),
             "private replay inventory"),
            (lambda report: report["retained_caller_replay"].update(historical_recursive_kernel_targets=[]),
             "retained caller identity"),
            (lambda report: report["emitter_preflight"].update(status="qualified"),
             "recorded emitter preflight"),
            (lambda report: report["emitter_preflight"]["model_inputs"].update(sources_aggregate="0" * 64),
             "recorded emitter preflight"),
            (lambda report: report["emitter_preflight"]["frozen_comparison"].update(candidate="0" * 64),
             "recorded emitter preflight"),
            (lambda report: report["emulator_pair"]["patched"].update(sail_sha256="0" * 64),
             "historical emulator identities"),
            (lambda report: report["holdfast"]["producer_contracts"].pop("q25am"),
             "producer contract inventory"),
            (lambda report: report["holdfast"]["producer_contracts"]["q25am"].update(producer_clauses_sha256="0" * 64),
             "producer contract identity"),
            (lambda report: report["current_reader_sources_sha256"].clear(),
             "recorded current readers differ"),
            (lambda report: report["focused_tests"]["test_sail_tag_outcomes"].update(cases=99),
             "focused check receipt"),
            (lambda report: report["controls"]["stale_pin"].update(verdict="passed"),
             "substitution/refusal controls"),
            (lambda report: report["q25am_start"].update(status="accepted"),
             "historical prerequisite text differs"),
        ):
            _report_variant(root, pin, manifest, mutate, message)

        # No amount of rehashing the active report can replace the bound checkout bytes.
        register = root / "docs/requirements-register.md"
        text = register.read_text(encoding="utf-8")
        register.write_text(text.replace("`riscv_f32ToBF16`", "`riscv_some_other_axiom`"), encoding="utf-8")
        _refuses(root, pin, "R-06-011 classified canonical FP axiom names")
        register.write_text(text, encoding="utf-8")
        report = json.loads(manifest.with_name("report.json").read_bytes())
        historical = report["retained_caller_replay"]["checkout_sha256"]
        for path in ("tools/opam/rocq.lock", "tools/opam/sail.lock", "tools/opam/sail-support-qualification.json"):
            source = root / path
            original = source.read_bytes()
            source.write_bytes(original + b"\n")
            _refuses(root, pin, "live caller input differs")
            source.write_bytes(original)
            mixed = {**historical, path: receipts.digest(source)}
            try:
                holdfast_q35.verify_caller_inputs(root, mixed)
            except holdfast_q35.Q35ReceiptError as exc:
                ensure("native producer differs" in str(exc), str(exc))
            else:
                raise AssertionError(f"substituted production input in the historical replay: {path}")


def emitter_transition() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    report = json.loads(read_record(evidence / "holdfast-q35-a7980fc-20261214/report.json"))
    retained = report["emitter_preflight"]
    stage0 = holdfast_q35._preflight_digest(retained)
    profile = receipts.digest(ROOT / "model/config/verifiedos.json")
    live: dict[str, Any] = emitter.preflight_checkout(ROOT)

    def verify() -> dict[str, Any]:
        return holdfast_q35._emulator(ROOT, evidence, report, profile, stage0)

    def reject(diagnostic: str) -> None:
        try:
            verify()
        except holdfast_q35.Q35ReceiptError as error:
            ensure(diagnostic in str(error), str(error))
        else:
            raise AssertionError(f"accepted preflight substitution: {diagnostic}")

    for group, field in (("model_inputs", "sources_aggregate"), ("model_inputs", "project_file_sha256"),
                         ("frozen_comparison", "candidate"), ("retained_source_inputs", "patch_sha256")):
        changed = deepcopy(live)
        changed[group][field] = "0" * 64
        with patch.object(emitter, "preflight_checkout", return_value=changed):
            reject("reviewed test refresh")

    # Replacing the recorded preflight with today's live inputs would invent a replay.
    report["emitter_preflight"] = live
    reject("historical Stage 0 handoff")
    report = json.loads(read_record(evidence / "holdfast-q35-5a30781-20261221/report.json"))
    bf16 = report["emitter_preflight"]
    ensure(verify()["handoff_preflight_matches_live"] is False, "credited a historical BF16 replay")
    with patch.object(holdfast_q35, "_BF16_PAIR_SHA", "0" * 64):
        reject("manifest digest mismatch")
    report["emitter_preflight"] = live
    reject("historical BF16 handoff")
    report["emitter_preflight"] = retained
    reject("historical BF16 handoff")
    report = json.loads(read_record(evidence / "holdfast-q35-aa48543-20261224/report.json"))
    vector = report["emitter_preflight"]
    replay = verify()
    ensure(replay["handoff_preflight_matches_live"] is False
           and replay["handoff_model_inputs"] == vector["model_inputs"]
           and replay["current_model_inputs"] == live["model_inputs"]
           and replay["current_sequential_pair"]["manifest_sha256"] == holdfast_q35._CURRENT_PAIR_SHA,
           "credited a historical vector replay or misattributed live inputs")
    with patch.object(holdfast_q35, "_VECTOR_PAIR_SHA", "0" * 64):
        reject("manifest digest mismatch")
    with (patch.object(holdfast_q35, "_CURRENT_PAIR", holdfast_q35._VECTOR_PAIR),
          patch.object(holdfast_q35, "_CURRENT_PAIR_SHA", holdfast_q35._VECTOR_PAIR_SHA)):
        reject("Sail sources differ")
    with (patch.object(holdfast_q35, "_VECTOR_PAIR", holdfast_q35._CURRENT_PAIR),
          patch.object(holdfast_q35, "_VECTOR_PAIR_SHA", holdfast_q35._CURRENT_PAIR_SHA)):
        reject("Sail sources differ")
    for stale in (retained, bf16, live):
        report["emitter_preflight"] = stale
        reject("historical vector and WFI handoff")
    report = json.loads(read_record(evidence / "holdfast-q35-36bfa91-20261227/report.json"))
    io = report["emitter_preflight"]
    ensure(verify()["handoff_preflight_matches_live"] is False, "credited a historical IO replay")
    with patch.object(holdfast_q35, "_IO_PAIR_SHA", "0" * 64):
        reject("manifest digest mismatch")
    with (patch.object(holdfast_q35, "_IO_PAIR", holdfast_q35._CURRENT_PAIR),
          patch.object(holdfast_q35, "_IO_PAIR_SHA", holdfast_q35._CURRENT_PAIR_SHA)):
        reject("Sail sources differ")
    for stale in (vector, live):
        report["emitter_preflight"] = stale
        reject("historical IO handoff")
    report["holdfast"]["revision"] = "a" * 40
    for stale in (bf16, vector, io):
        report["emitter_preflight"] = stale
        reject("differs from live checkout")
    report["emitter_preflight"] = live
    result = verify()
    ensure(result["handoff_preflight_matches_live"] is True, "fresh matching preflight refused")
    current = result["current_sequential_pair"]
    ensure(current["manifest_sha256"] == holdfast_q35._CURRENT_PAIR_SHA
           and set(current["outputs"]) == set(holdfast_q35._OUTPUTS), "missing current sequential pair")
    report["emitter_preflight"] = retained
    reject("differs from live checkout")
    report["emitter_preflight"] = live

    # Keep the preflight intact and recompute the outer manifest after replacing a member.
    with tempfile.TemporaryDirectory(prefix="vos-q35-emulator-") as temp:
        root = Path(temp)
        for name in (holdfast_q35._EMULATOR, holdfast_q35._PAIR, holdfast_q35._CURRENT_PAIR):
            copy_records(evidence / name, root / name)
        evidence = root
        directory = root / holdfast_q35._CURRENT_PAIR
        manifest = directory / "manifest.json"
        original = manifest.read_bytes()

        def substitute(member: str, mutate: Callable[[dict[str, Any]], object], diagnostic: str) -> None:
            path = directory / member
            before = path.read_bytes()
            data = json.loads(before)
            mutate(data)
            after = json.dumps(data, sort_keys=True).encode()
            rewritten = json.loads(original)
            rewritten["files"][member].update(bytes=len(after), sha256=receipts.digest_bytes(after))
            path.write_bytes(after)
            manifest.write_text(json.dumps(rewritten), encoding="utf-8")
            with patch.object(holdfast_q35, "_CURRENT_PAIR_SHA", receipts.digest(manifest)):
                reject(diagnostic)
            path.write_bytes(before)
            manifest.write_bytes(original)

        def change_source(record: dict[str, Any]) -> None:
            digests = record["sources"]["sources"]["sha256"]
            digests[next(iter(digests))] = "0" * 64

        with patch.object(emitter, "preflight_checkout", return_value=live):
            substitute("comparison.json", change_source, "Sail sources differ")
            for key in ("configuration", "project_file", "target_cmake"):
                substitute("comparison.json", lambda doc, k=key: doc["sources"][k].update(sha256="0" * 64),
                           f"pair {key} differs")
            substitute("comparison.json", lambda doc: doc["comparisons"].update({"sail_riscv_model.h": False}),
                       "pair comparison differs")
            substitute("stock.json", lambda doc: doc.update(exit=False), "stock execution differs")
            substitute("patched.json", lambda doc: doc["toolchain"]["rocq_plugin"].update(sha256="0" * 64),
                       "patched toolchain differs")
            substitute("stock.json", lambda doc: doc["argv"].remove("--dsequential"), "stock command differs")
            stock = json.loads((directory / "stock.json").read_bytes())["argv"]
            stock_cache = stock[stock.index("--memo-z3-path") + 1]
            substitute("patched.json", lambda doc: doc["argv"].__setitem__(
                doc["argv"].index("--memo-z3-path") + 1, stock_cache), "patched command differs")
            substitute("stock.json", lambda doc: doc["outputs"].pop("sail_riscv_model.cpp"), "stock output inventory")
            substitute("patched.json", lambda doc: doc["outputs"]["sail_riscv_model.h"].update(sha256="0" * 64),
                       "generated outputs differ")


def reader_sources() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    with tempfile.TemporaryDirectory(prefix="vos-holdfast-q35-") as temp:
        root = Path(temp)
        manifest = _fixture(root, pin)
        report = json.loads(manifest.with_name("report.json").read_bytes())
        original = report["retained_caller_replay"]["reader_sources_sha256"]
        live = holdfast_q35.verify_reader_sources(root, original)
        grammar = "tools/vos/requirement_ids.py"
        ensure(grammar in live and not {"tools/vos/register.py", "tools/vos/corpus.py"} & live.keys(),
               "proof citations need the token grammar alone")
        ensure(holdfast_q35.verify_reader_sources(root, live) == live, "current sources match directly")
        for damaged in (dict(original), dict(live)):
            damaged.pop("tools/vos/proofcites.py")
            try:
                holdfast_q35.verify_reader_sources(root, damaged)
            except holdfast_q35.Q35ReceiptError:
                continue
            raise AssertionError("a partial reader manifest received credit")
        _report_variant(root, pin, manifest,
                        lambda r: r["private_replay"].update(reader_source_count=0),
                        "private replay inventory")
        _report_variant(root, pin, manifest,
                        lambda r: r.update(driver_sha256=holdfast_q35._OPT_IN_DRIVER),
                        "recorded current readers differ")
        _report_variant(root, pin, manifest,
                        lambda r: r.update(driver_sha256="0" * 64),
                        "recorded current readers differ")
        if pin["revision"] == holdfast_handoff_census.ROUNDTRIP_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=receipts.digest(root / r["driver_path"])),
                            "caller round trip handoff or its driver")
        elif pin["revision"] == holdfast_handoff_census.HANDOFF_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._ROUNDTRIP_DRIVER),
                            "callback handoff or its driver")
        elif pin["revision"] == holdfast_handoff_census.SCHEDULE_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=receipts.digest(root / r["driver_path"])),
                            "schedule handoff or its driver")
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._HANDOFF_DRIVER),
                            "schedule handoff or its driver")
        elif pin["revision"] == holdfast_handoff_census.VERDICT_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._SCHEDULE_DRIVER),
                            "verdict handoff or its driver")
        elif pin["revision"] == holdfast_handoff_census.STORAGE_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._VERDICT_DRIVER),
                            "storage handoff or its driver")
        elif pin["revision"] == holdfast_handoff_census.OWNER_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=receipts.digest(root / r["driver_path"])),
                            "owner handoff or its driver")
        elif holdfast_handoff_census.requires_packet_owner(pin["revision"]):
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._OWNER_DRIVER),
                            "recorded current readers differ from the live driver")
        if pin["revision"] == holdfast_q35._COFIX_HANDOFF_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(current_reader_sources_sha256=live),
                            "cofix handoff or its driver")
        if pin["revision"] == holdfast_handoff_census.SENTRY_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=holdfast_q35._EXECUTION_DRIVER),
                            "sentry handoff or its driver")
        if pin["revision"] == holdfast_q35._BF16_HANDOFF_REVISION:
            _report_variant(root, pin, manifest,
                            lambda r: r.update(driver_sha256=receipts.digest(root / r["driver_path"])),
                            "indexed handoff or its driver")
        for name in (grammar, "tools/vos/proofaudit.py", "tools/vos/proofenv.py"):
            path = root / name
            source = path.read_bytes()
            path.write_bytes(source + b"\n")
            _refuses(root, pin, "live proof reader closure differs")
            path.write_bytes(source)


def stage0_controls() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    with tempfile.TemporaryDirectory(prefix="vos-q35d-controls-") as temp:
        root = Path(temp)
        _fixture(root, pin)
        run = root / holdfast_pin.EVIDENCE_REL / holdfast_q35._RETURNS
        manifest = run / "manifest.json"
        original = manifest.read_bytes()

        def substitute(name: str, change: Callable[[bytes], bytes], diagnostic: str) -> None:
            member = run / name
            before = member.read_bytes()
            after = change(before)
            ensure(after != before, f"inactive control for {name}")
            revised = json.loads(original)
            revised["files"][name].update(bytes=len(after), sha256=receipts.digest_bytes(after))
            member.write_bytes(after)
            manifest.write_text(json.dumps(revised), encoding="utf-8")
            with patch.object(holdfast_q35, "_RETURNS_SHA", receipts.digest(manifest)):
                _refuses(root, pin, diagnostic)
            member.write_bytes(before)
            manifest.write_bytes(original)

        for key, value, message in (
            ("holdfast_revision", pin["revision"], "reduction provenance"),
            ("canonical_manifest_sha256", "0" * 64, "reduction provenance"),
            ("argv", ["rocq", "c", "Stage0.v"], "reduction command"),
            ("sources_sha256", {}, "live reduction inputs"),
            ("function_contracts_proved", True, "reduction status"),
            ("signed_image_bytes_independently_matched", True, "reduction status"),
            ("refusal_controls", [], "refusal controls"),
            ("peak_rss_kib", 1, "resource measurement"),
        ):
            def alter(raw: bytes, field: str = key, changed: object = value) -> bytes:
                return json.dumps({**json.loads(raw), field: changed}).encode()

            substitute("report.json", alter, message)
        substitute("Stage0.v.txt", lambda data: data + b"\n", "reduction source")
        substitute("stdout.txt", lambda data: data.replace(b"BadReturn", b"Budget"), "refusal")
        substitute("stdout.txt", lambda data: data.replace(b"0 36)", b"1 36)"), "slot oracle")
        no_anchor = deepcopy(pin)
        no_anchor["historical_replays"] = [item for item in pin["historical_replays"]
                                           if not item["path"].startswith("holdfast-q35-d52b107-")]
        _refuses(root, no_anchor, "historical handoff revision")
        for relative in (q35d.ORACLE, "tools/cheriasm/asm.py", "tools/cheriasm-pin.json", "tools/cheriasm/py.typed",
                         "tools/generated/dialect-table.json"):
            source = root / relative
            original_source = source.read_bytes()
            source.write_bytes(original_source + b"\n")
            _refuses(root, pin, "live reduction inputs")
            source.write_bytes(original_source)


def cases() -> list[Case]:
    return [
        Case("retained native development identities, pending production inputs", retained_q35),
        Case("handoff rename binds the retired and replacement modules", handoff_source_rename),
        Case("recomputed manifest and changed source refusal controls", recomputed_manifest_controls),
        Case("historical emitter handoffs bind their original model and the reviewed live comparison", emitter_transition),
        Case("exact proof reader transitions", reader_sources),
        Case("Q35d reduction refuses stale inputs, changed outcomes and rehashed claims", stage0_controls),
    ]
