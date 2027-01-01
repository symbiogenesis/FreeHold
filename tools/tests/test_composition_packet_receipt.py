# SPDX-License-Identifier: Apache-2.0
"""Focused controls for the read-only active packet package receipt verifier."""

import argparse
import copy
import io
import json
import tempfile
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import Any, cast

from tests.harness import Case, ensure
from tests.test_composition_packet import (
    CALL_LAYOUT_PATH,
    CONFIG_PATH,
    REVISION,
    ROOT,
    _expect_packet_error,
    _write_protected_dir,
)
from vos import (
    asm,
    composition_packet,
    composition_packet_receipt,
    holdfast_guard_branches,
    holdfast_handoff_census,
    holdfast_packet_history,
    holdfast_packet_placement,
    holdfast_pin,
    holdfast_pin_replay,
    image,
    package_artifacts,
    trace,
)
from vos.cli.holdfast_pin import _cmd_packet_package
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True


@contextmanager
def _package() -> Generator[tuple[Path, dict[str, Any], dict[str, Any], dict[str, Any]]]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        configuration = root / "model/config/verifiedos.json"
        configuration.parent.mkdir(parents=True)
        configuration.write_bytes(CONFIG_PATH.read_bytes())
        layout = root / composition_packet.CALL_LAYOUT_REL
        layout.parent.mkdir(parents=True)
        layout.write_bytes(CALL_LAYOUT_PATH.read_bytes())
        protected = _write_protected_dir(root / "protected")
        stream, report = composition_packet.extract_protected_stream(protected, expected_revision=REVISION)
        assembled = composition_packet.assemble_standalone(
            stream, check_placements=(0x80100000, 0x80400000), configuration_path=configuration)
        report["producers"] = {"configuration": {"sha256": package_artifacts.digest(configuration.read_bytes())}}
        report["cases"]["short"]["symbols"] = {
            name: assembled["base"] + assembled["offsets"][name] for name in (
                composition_packet.RAW_ENTRY_SYMBOL, composition_packet.CHECKED_ENTRY_SYMBOL)
        }
        (protected / "report.json").write_bytes(package_artifacts.canonical(report))
        args = argparse.Namespace(protected_dir="protected", configuration="model/config/verifiedos.json",
                                  encoding_table=None, history_dir=None, guard_dir=None, simulator=None,
                                  expected_revision=REVISION, active_q25ba=False, base="0x80000000",
                                  check_base=["0x80100000", "0x80400000"], compose_dir="out/package", json=True)
        out = io.StringIO()
        with redirect_stdout(out):
            ensure(_cmd_packet_package(root, args) == 0, "synthetic protected package export failed")
        receipt = json.loads(out.getvalue())
        receipt["q25ba_pin_revision"] = REVISION
        inputs = {
            "revision": REVISION, "pin_revision": REVISION,
            "report_bytes": (protected / "report.json").read_bytes(),
            "component": (protected / "packet_component.c").read_bytes(),
            "preprocessed": (protected / "compiler/packet_component.i").read_bytes(),
            "assembly": (protected / "compiler/packet_component.s").read_bytes(),
            "configuration": configuration.read_bytes(), "call_layout": layout.read_bytes(),
        }
        yield root, receipt, assembled, inputs


def _matched() -> None:
    with _package() as (root, receipt, assembled, inputs):
        verified = composition_packet_receipt._compare_payload(root, receipt, assembled, **inputs)
        ensure(verified["status"] == "matched", "exact package receipt not matched")
        ensure(verified["artifact"] == receipt["fixed_package_sha256"], "artifact differs")
        ensure(verified["production_admission"] is False, "development checks cannot confer admission")
        ensure(verified["installed_wiring"] == "pending-import-sentry-and-caller-derivation",
               "installed wiring cannot follow from package checks")
        # Rechecking is repeatable and does not alter the observed image.
        image = root / receipt["composed_image"]["image"]["path"]
        before = image.read_bytes()
        ensure(composition_packet_receipt._compare_payload(root, receipt, assembled, **inputs) == verified,
               "recheck changed the verdict")
        ensure(image.read_bytes() == before, "read-only check changed its image")


def _refuses_metadata_drift() -> None:
    with _package() as (root, receipt, assembled, inputs):
        for field, value in (
            ("q25ba_pin_revision", "a" * 40),
            ("protected_report_sha256", "a" * 64),
            ("production_admission", True),
            ("raw_entry_excluded_from_exports", False),
            ("rx_sha256", "a" * 64),
        ):
            changed = {**receipt, field: value}
            _expect_packet_error("packet receipt package differs",
                                 lambda candidate=changed: composition_packet_receipt._compare_payload(
                                     root, candidate, assembled, **inputs), field)
        changed = copy.deepcopy(receipt)
        changed["fixed_package"]["context"]["descriptor"] = "a" * 64
        # Even a recomputed package identity cannot replace the checked descriptor.
        changed["fixed_package_sha256"] = package_artifacts.digest(
            package_artifacts.canonical(changed["fixed_package"]))
        _expect_packet_error("packet receipt package differs",
                             lambda: composition_packet_receipt._compare_payload(
                                 root, changed, assembled, **inputs), "rebound descriptor")
        changed = copy.deepcopy(receipt)
        changed["composed_image"]["static_storage"]["loaded_bytes_by_memory_class"]["FirstClass"]["code"] += 4
        _expect_packet_error("composed image differs",
                             lambda: composition_packet_receipt._compare_payload(
                                 root, changed, assembled, **inputs), "changed storage summary")


def _refuses_substituted_recipe() -> None:
    with _package() as (root, receipt, assembled, inputs):
        changed = copy.deepcopy(receipt)
        path = root / changed["composed_image"]["recipe"]
        recipe = json.loads(path.read_bytes())
        recipe["memory"] = list(reversed(recipe["memory"]))
        # A semantically equivalent order still isn't the configuration-owned recipe bytes.
        raw = package_artifacts.canonical(recipe)
        path.write_bytes(raw)
        changed["composed_image"]["recipe_sha256"] = package_artifacts.digest(raw)
        _expect_packet_error("packet receipt recipe differs",
                             lambda: composition_packet_receipt._compare_payload(
                                 root, changed, assembled, **inputs), "rebound recipe")


def _refuses_changed_payload() -> None:
    with _package() as (root, receipt, assembled, inputs):
        image = root / receipt["composed_image"]["image"]["path"]
        original = image.read_bytes()
        image.write_bytes(original[:-1])
        try:
            composition_packet_receipt._compare_payload(root, receipt, assembled, **inputs)
        except package_artifacts.PackageError:
            pass
        else:
            raise AssertionError("truncated local ELF accepted")
        image.write_bytes(original)
        object_path = root / receipt["composed_image"]["store"] / "objects" / f"{receipt['rx_sha256']}.bin"
        object_path.write_bytes(b"changed")
        try:
            composition_packet_receipt._compare_payload(root, receipt, assembled, **inputs)
        except package_artifacts.PackageError:
            pass
        else:
            raise AssertionError("changed stored object accepted")


def _refuses_raw_alias() -> None:
    with _package() as (root, receipt, assembled, inputs):
        record = receipt["composed_image"]["image"]
        path = root / record["path"]
        original = image.read_fixed_loads(path.read_bytes())
        base = assembled["base"]
        section = image.FixedSection(f".{composition_packet.PACKAGE_ID}.text", base, assembled["rx"], executable=True)
        alias = {"alternate_entry": (section.name, base + receipt["raw_entry_internal_offset"])}
        changed = image.elf_bytes([section], alias, base)
        ensure(image.read_fixed_loads(changed) == original, "alias control changed physical loads")
        path.write_bytes(changed)
        record["sha256"] = package_artifacts.digest(changed)
        _expect_packet_error("without symbol aliases", lambda: composition_packet_receipt._compare_payload(
            root, receipt, assembled, **inputs), "rebound image with a raw entry alias")


def _refuses_wrong_active_pin() -> None:
    pin = holdfast_pin.load_pin(ROOT)
    other = "0" * 40 if pin["revision"] != "0" * 40 else "1" * 40
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "receipt.json"
        path.write_text(json.dumps({"q25ba_pin_revision": other}), encoding="utf-8")
        _expect_packet_error("packet receipt active pin differs",
                             lambda: composition_packet_receipt.verify_active(ROOT, path, root), "stale pin")


def _retained_metadata() -> None:
    with _package() as (root, receipt, assembled, inputs):
        result = composition_packet_receipt._compare_payload(root, receipt, assembled, **inputs)
        raw = package_artifacts.canonical(receipt)
        # This fixture tests metadata comparisons, not real trace execution.
        observations = {"scope": "synthetic-replay-fixture"}
        projection = {"cases": {}, "distinct_offsets": 0}
        result["retired_component"] = projection
        traces = {hex(base): package_artifacts.digest(str(base).encode()) for base in receipt["checked_code_bases"]}
        placements: dict[str, object] = {"guard_branches": {"arena_tag": {
            "traces_sha256": traces, "retirements_by_word_sha256": "3" * 64,
        }}}
        result["translated_sail"] = placements
        result.update({"receipt_sha256": package_artifacts.digest(raw), "protected_entry_replay": observations})
        recipe = (root / receipt["composed_image"]["recipe"]).read_bytes()

        def compare(verification: dict[str, Any], recipe_bytes: bytes = recipe) -> dict[str, object]:
            return composition_packet_receipt._compare_retained_metadata(
                receipt, raw, verification, recipe_bytes, inputs["call_layout"],
                root / "model/config/verifiedos.json", inputs["configuration"],
                REVISION, REVISION, inputs["report_bytes"], observations, "a" * 64, projection, placements=placements)

        verified = compare(result)
        ensure(verified["exact_elf_cas_replayed"] is False, "metadata-only validator claimed byte replay")
        ensure(verified["production_admission"] is False, "metadata-only validator claimed production admission")
        changed = copy.deepcopy(result)
        cast(dict[str, Any], changed["cas_objects"]).pop(receipt["rx_sha256"])
        _expect_packet_error("retained verification differs", lambda: compare(changed), "incomplete CAS inventory")
        changed = copy.deepcopy(result)
        changed["protected_entry_replay"] = {"scope": "different-replay"}
        _expect_packet_error("retained verification differs", lambda: compare(changed), "different retained replay")
        changed = result.copy()
        del changed["retired_component"]
        _expect_packet_error("retained verification differs", lambda: compare(changed), "missing RX projection")
        changed["retired_component"] = projection | {"distinct_offsets": 1}
        _expect_packet_error("retained verification differs", lambda: compare(changed), "changed RX projection")
        _expect_packet_error("retained recipe differs", lambda: compare(result, recipe + b"\n"),
                             "changed recipe bytes")
        for label in ("dropped placement", "stale trace", "changed visits"):
            altered: dict[str, Any] = copy.deepcopy(result)
            branch = altered["translated_sail"]["guard_branches"]["arena_tag"]
            if label == "dropped placement":
                branch["traces_sha256"].pop(next(iter(traces)))
            elif label == "stale trace":
                branch["traces_sha256"][next(iter(traces))] = "0" * 64
            else:
                branch["retirements_by_word_sha256"] = "4" * 64
            _expect_packet_error("retained verification differs", lambda a=altered: compare(a), label)


def _retained_trace_observations() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    bundle = evidence / "holdfast-q25ba-d52b107-20261206"
    receipt = json.loads((evidence / "holdfast-packet-package-d52b107-20261206/packet-package.json").read_bytes())
    manifest = json.loads((bundle / "manifest.json").read_bytes())
    active_report = read_record(bundle / "protected-entry-report.json")
    recorded = json.loads((bundle / "protected-entry-replay.json").read_bytes())

    def observe(replay: dict[str, Any], bound: int | None = None) -> dict[str, object]:
        return composition_packet_receipt._retained_trace_observations(
            bundle, manifest, active_report, replay, CALL_LAYOUT_PATH.read_bytes(), receipt, stack_bound=bound)

    observed = observe(recorded)
    projection = cast(dict[str, Any], observed["retired_component"])
    ensure(set(projection["cases"]) == set(recorded["cases"]), "partial packet component projection")
    ensure(0 < projection["distinct_offsets"] < receipt["rx_bytes"] // 4, "unexpected RX coverage")
    ensure(observed["development_guard_traces"] == recorded["cases"], "retained guard observations differ")
    ensure(sorted(cast(dict[str, object], observed["development_caller_traces"])) == sorted(recorded["cases"]),
           "retained traces are missing caller observations")
    callers = cast(dict[str, Any], observed["development_caller_traces"])
    peak = max(case["stack"]["peak_bytes"] for case in callers.values())
    available = min(case["stack"]["available_bytes"] for case in callers.values())
    ensure(observe(recorded, peak) == observed == observe(recorded, available), "valid stack bounds changed observations")
    _expect_packet_error("frame bound", lambda: observe(recorded, peak - 16), "peak beyond nested bound")
    _expect_packet_error("frame bound", lambda: observe(recorded, available + 16), "insufficient caller stack")
    changed = copy.deepcopy(recorded)
    changed["cases"]["short"]["retired"] += 1
    _expect_packet_error("retained protected entry trace observations differs", lambda: observe(changed),
                         "changed retained observation")


def _translated_component_words() -> None:
    guard, resume = 0x80004000, 0x80000040
    raw = guard + 8
    case = {"guard_pc": guard, "resume_pc": resume, "symbols": {composition_packet.RAW_ENTRY_SYMBOL: raw},
            "elf_sha256": "a" * 64}
    receipt = {"rx_bytes": 12, "raw_entry_internal_offset": raw - guard}
    image = bytes.fromhex("13000000 00000000 67800000")
    lines = [f"I {i} {pc:016X} {word:08X}" for i, (pc, word) in enumerate((
        (resume - 4, 0x700e7), (guard, 0x13), (raw, 0x8067), (resume, 0x13),
    ))]
    words: dict[int, int] = {}
    project = composition_packet_receipt._component_words
    result = project(lines, case, receipt, words, image)
    ensure(result["retired"] == 2 and words == {0: 0x13, 8: 0x8067}, "wrong translated footprint")
    ensure(project(lines, case, receipt, words, None) == result, "native and trace projections differ")
    _expect_packet_error("actual packet RX", lambda: project(lines, case, receipt, {}, bytes(len(image))),
                         "changed native instruction")
    _expect_packet_error("translated raw entry", lambda: project(
        lines, case, receipt | {"raw_entry_internal_offset": 4}, {}, image), "rebound raw entry")
    _expect_packet_error("conflicting trace words", lambda: project(lines, case, receipt, {0: 0}, None),
                         "same offset with a different word")
    _expect_packet_error("outside the protected packet call", lambda: project(
        [*lines, lines[2]], case, receipt, {}, None), "raw reentry after return")
    _expect_packet_error("outside the protected packet call", lambda: project(
        lines, case, receipt | {"rx_bytes": 8}, {}, None), "retired PC outside fixed RX")


def _translated_histories() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    bundle = evidence / "holdfast-q25ba-64253b0-20261229"
    receipt = json.loads((evidence / "holdfast-packet-package-64253b0-20261229/packet-package.json").read_bytes())
    manifest = json.loads((bundle / "manifest.json").read_bytes())
    report = holdfast_pin_replay._bundle_member_json(bundle, manifest, "protected-history.json")
    logs = {name: holdfast_pin_replay._bundle_member_bytes(bundle, manifest, f"history-{name}.sail.log.gz")
            for name in holdfast_packet_history.ALL_CASES}
    hp = holdfast_packet_placement
    bases = [0x80100000, 0x80300000]
    size = receipt["rx_bytes"]

    def project() -> dict[str, Any]:
        return hp.projection(report, logs, bases, size, CONFIG_PATH)

    selected = project()
    ensure(set(selected["cases"]) == set(logs), "incomplete translated packet suite")
    for name, row in selected["cases"].items():
        ensure(set(row["traces_sha256"]) == {hex(base) for base in bases}
               and len(set(row["traces_sha256"].values())) == len(bases), f"{name} lost its placement identity")
    _expect_packet_error("needs original ELFs", lambda: hp.projection(
        report, logs, bases, size, CONFIG_PATH, directory=bundle), "partial live replay")
    _expect_packet_error("wrong executable", lambda: hp.projection(
        report, logs, bases, size, CONFIG_PATH, directory=bundle, rx=b"x", simulator=CONFIG_PATH), "substituted RX")
    bases[0] = 0x80000000
    _expect_packet_error("leave the development caller", project, "translated package overlaps caller")
    bases[0] = 0x80100000
    case = report["cases"]["full"]
    source = trace.normalize_commit(logs["full"].decode().splitlines())
    translated = hp._translate(source, case, size, bases[0])
    for address in ({"resume_pc": float(case["resume_pc"])}, {"guard_pc": case["guard_pc"] + 2}):
        try:
            hp._translate(source, case | address, size, bases[0])
        except ValueError as error:
            ensure("entry derivation addresses" in str(error), str(error))
        else:
            raise AssertionError("accepted a fractional or unaligned entry address")
    ensure(package_artifacts.digest("\n".join(translated).encode()) ==
           selected["cases"]["full"]["traces_sha256"][hex(bases[0])], "wrong translated digest")
    paired = list(zip(source, translated, strict=True))
    guard, resume = case["guard_pc"], case["resume_pc"]
    entry = next(i for i, row in enumerate(source) if row.startswith(f"I {guard:016X} "))
    returned = next(i for i, row in enumerate(source) if row.startswith(f"I {resume:016X} "))
    ensure(translated[entry] == f"I {bases[0]:016X} {source[entry].split()[-1]}",
           "guard must start at the package base with its original word")
    ensure(translated[returned:] == source[returned:], "caller resumption and exit moved")
    outer = f"{0xE900000000000000 | resume:016X}"
    for op in ("W", "R"):
        links = [(old, new) for old, new in paired if old.startswith(op + " ") and " 8 1 E9" in old]
        ensure(any(old.endswith(outer) and old == new for old, new in links), "external return sentry moved")
        nested = [(old, new) for old, new in links if old != new]
        ensure(bool(nested) and all(before.split()[:-1] == after.split()[:-1] and
                              int(after.split()[-1], 16) - int(before.split()[-1], 16) == bases[0] - guard
                              for before, after in nested), "internal sentry displacement changed")
    for prefix in (f"I {guard:016X} ", "X 14 1 E88", "W ", "R "):
        i = next(i for i, (before, after) in enumerate(paired) if before.startswith(prefix) and before != after)
        altered = translated.copy()
        altered[i] = source[i]
        _placement_refusal(altered, translated)
    store = next(i for i, row in enumerate(translated) if row.startswith("W ") and row.split()[3] == "0")
    for field in (1, 3, 4):
        altered = translated.copy()
        parts = altered[store].split()
        parts[field] = f"{int(parts[field], 16) ^ 1:0{len(parts[field])}X}"
        altered[store] = " ".join(parts)
        _placement_refusal(altered, translated)
    _placement_refusal(translated[:-1], translated)
    _placement_refusal([*translated, translated[-1]], translated)
    for old in (source[entry - 8], source[entry - 5], source[entry - 3]):
        malformed = source.copy()
        malformed[malformed.index(old)] = old[:-1] + ("1" if old.endswith("0") else "0")
        try:
            hp._translate(malformed, case, size, bases[0])
        except ValueError as error:
            ensure("entry derivation" in str(error), str(error))
        else:
            raise AssertionError("changed source entry derivation accepted")
    logs["full"] = logs["partial"]
    _expect_packet_error("history", project, "substituted protected history")
    del logs["truncated"]
    _expect_packet_error("inventory", project, "missing guard refusal")


def _translated_guards() -> None:
    """Relocate the original caller and every refusal, including both derivations of sealed arguments."""
    bundle = ROOT / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-d1c0dda-20261231"
    manifest = json.loads((bundle / "manifest.json").read_bytes())
    report = holdfast_pin_replay._bundle_member_json(bundle, manifest, "protected-history.json")
    matrix = holdfast_pin_replay._bundle_member_json(bundle, manifest, "packet-entry-audit.json")["guard_branches"]
    logs = {name: holdfast_pin_replay._bundle_member_bytes(bundle, manifest, f"history-{name}.sail.log.gz")
            for name in holdfast_packet_history.ALL_CASES}
    reference = report["cases"]["truncated"]
    size = 4 * reference["scalar_words"] - (reference["guard_pc"] - asm.TEXT_BASE)
    bases = [0x80100000, 0x80200000, 0x80500000]
    receipt = {"rx_bytes": size, "checked_code_bases": bases, "producer_revision": report["producer_revision"],
               "component_assembly_sha256": report["component_assembly_sha256"]}
    selected = composition_packet_receipt._placements(bundle, manifest, receipt, CONFIG_PATH)
    for key, cases in (("cases", report["cases"]), ("guard_branches", matrix["cases"])):
        projected = cast(dict[str, Any], selected[key])
        ensure(set(projected) == set(cases), f"incomplete {key} placements")
        for name, row in projected.items():
            counts = cases[name]["retirements_by_word"]
            ensure(row["retirements_by_word_sha256"] == package_artifacts.digest(holdfast_packet_history._canonical(counts))
                   and row["original_elf_sha256"] == cases[name]["elf_sha256"], f"wrong word counts or ELF for {name}")
            ensure(set(row["traces_sha256"]) == {hex(base) for base in bases}
                   and len(set(row["traces_sha256"].values())) == len(bases), f"incomplete traces for {name}")
    hp = holdfast_packet_placement
    _expect_packet_error("guard branch inventory", lambda: hp.projection(report, logs, bases, size, CONFIG_PATH),
                         "missing guard coverage")
    counts = report["cases"]["full"]["retirements_by_word"]
    counts[0] -= 1
    counts[-1] += 1
    _expect_packet_error("full visits", lambda: hp.projection(report, logs, bases, size, CONFIG_PATH, matrix=matrix),
                         "shifted retirement with unchanged total")
    predictions = holdfast_guard_branches.verified_cases(
        matrix, reference, logs["truncated"], report["producers"], holdfast_handoff_census.STORAGE_SOURCES,
    )
    for name, (register, reason, stdout) in predictions.items():
        if reason != "sealed":
            continue
        case = matrix["cases"][name]["observed"]
        source = trace.normalize_commit(stdout.decode().splitlines())
        guard = case["guard_pc"]
        base = bases[0]
        relocated = hp._translate(source, case, size, base, sealed=register)
        for reg in (register, 14):
            original = f"X {reg} 1 {hp._FORWARD | guard:016X}"
            new = f"X {reg} 1 {hp._FORWARD | base:016X}"
            ensure(relocated.count(new) == 1 and original not in relocated, f"{name} stale c{reg} sentry")
            changed = relocated.copy()
            changed[changed.index(new)] = original
            _placement_refusal(changed, relocated)
        # Populate the retired words of a synthetic image and verify both instruction pairs in the new ELF.
        text = bytearray(guard - asm.TEXT_BASE + size)
        for row in source:
            if row.startswith("I "):
                _, pc, word = row.split()
                offset = int(pc, 16) - asm.TEXT_BASE
                text[offset:offset + 4] = int(word, 16).to_bytes(4, "little")
        elf = image.elf_bytes([
            image.FixedSection(".text", asm.TEXT_BASE, bytes(text), executable=True),
            image.FixedSection(".data", asm.DATA_BASE, bytes(8), writable=True),
        ], {"_start": (".text", asm.TEXT_BASE), "tohost": (".data", asm.DATA_BASE)}, asm.TEXT_BASE)
        placed = hp._placed(elf, case, bytes(text[-size:]), base, sealed=register)
        executable = image.read_fixed_loads(placed).executable_image()
        for row in relocated:
            if row.startswith("I "):
                _, pc, word = row.split()
                ensure(executable.word(int(pc, 16)) == int(word, 16), f"{name} stale translated word at {pc}")


def _placement_refusal(altered: list[str], expected: list[str]) -> None:
    try:
        holdfast_packet_placement._match_records(altered, expected)
    except ValueError as error:
        ensure("retirement or effect differs" in str(error), str(error))
    else:
        raise AssertionError("translated packet trace substitution accepted")


def cases() -> list[Case]:
    return [
        Case("composition-packet-receipt-matched", _matched),
        Case("composition-packet-receipt-metadata-refusals", _refuses_metadata_drift),
        Case("composition-packet-receipt-recipe-refused", _refuses_substituted_recipe),
        Case("composition-packet-receipt-payload-refused", _refuses_changed_payload),
        Case("composition-packet-receipt-raw-alias-refused", _refuses_raw_alias),
        Case("composition-packet-receipt-stale-pin-refused", _refuses_wrong_active_pin),
        Case("composition-packet-receipt-retained-metadata", _retained_metadata),
        Case("composition-packet-receipt-retained-trace-observations", _retained_trace_observations),
        Case("composition-packet-receipt-translated-component-words", _translated_component_words),
        Case("composition-packet-receipt-all-exit-placements", _translated_histories),
        Case("composition-packet-receipt-guard-placements", _translated_guards),
    ]
