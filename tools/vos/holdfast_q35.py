# SPDX-License-Identifier: Apache-2.0
"""Check the retained Q35 development receipt without invoking native tools."""

import gzip
import importlib
import json
import re
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any, Final, cast

from ci import sail_emitter_qualification as emitter
from vos import (
    holdfast_handoff_census,
    holdfast_pin,
    proofaudit,
    python_dependencies,
    receipts,
    register,
    rocqterm,
)
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record, record_exists

# The immutable native anchors are also named by the Q35 replay producer.
_CALLER: Final = "holdfast-q35-db9179c-20261202"
_CALLER_SHA: Final = "b21a457291162450c68d167ff49738b271ab6bb3e697d1a72d737a1729eaee21"
_EMULATOR: Final = "holdfast-q35-9cdf5ce-20261129"
_EMULATOR_SHA: Final = "1d22a1a2382f7ee6a0b9e697473ace5eefcd495a496e65d4de02c59baa39c1fa"
_PAIR: Final = "q35p-holdfast-emulator-refresh-20261125"
_BF16_PAIR: Final = "q35p-holdfast-emulator-refresh-20261215"
_BF16_PAIR_SHA: Final = "4f8967990ff4976e1d65e14f8c904668a032cfde8738b44f478e371bfc3b905b"
_VECTOR_PAIR: Final = "q35p-holdfast-emulator-refresh-20261224"
_VECTOR_PAIR_SHA: Final = "89c0cd9ae70af0e46718fca78b93c3d6caeabf53a51940f087cdedc2b52ca57c"
_IO_PAIR: Final = "q35p-holdfast-emulator-refresh-20261227"
_IO_PAIR_SHA: Final = "61142c6b1e68bbb9a40e30c9982cdd52d4cd6e3757c56cde92fffac35ab3dc27"
_CURRENT_PAIR: Final = "q35p-holdfast-emulator-tests-20261228"
_CURRENT_PAIR_SHA: Final = "f11e725e130dd9ae878c75751c4e05a4fe9d05689f05e5cf5576a2b17b399963"
_OUTPUTS: Final = ("sail_riscv_config_schema.json", "sail_riscv_model.cpp", "sail_riscv_model.h")
_RETURNS: Final = "q35d-stage0-returns-d52b107-20261212"
_RETURNS_SHA: Final = "67cfd37b808beae2d3294ba95b692761da9b2d9d4395cbefa905c8e0360d41ef"
# Keep each historical handoff bound to its original preflight.
_PRE_BF16_REVISION: Final = "a7980fcfa2b7b06a6508341a07cd735549745c27"
_BF16_HANDOFF_REVISION: Final = "5a307810fc61671992de7f0224fe676b34da3f98"
_VECTOR_HANDOFF_REVISION: Final = holdfast_handoff_census.PACKET_SUCCESS_REVISION
_COFIX_HANDOFF_REVISION: Final = holdfast_handoff_census.PACKET_INSTANCE_REVISION
_VECTOR_PREFLIGHT: Final = "8f03733b0f169418aae4ead8c35b8ddf1f1299c96714e086ce1a2350a0def3ed"
_BF16_PREFLIGHT: Final = "c057c9dcb51cd3b5214312901edb33dbfa99e3c56a5a4db66bbd57a5bda54d39"
_IO_PREFLIGHT: Final = "4ee5225b05c788ff8e22a36cd1db9111b32d1d7a098fb19d8fc5f0a9b39d2f40"
_CURRENT_PREFLIGHT: Final = "d3c1c1e0e708f1bd8d6e9e4ceaf52d44d902e2d2c288e1fdcdad72930bba24c4"
_PRODUCERS: Final = frozenset((
    "q25am", "q25an", "q25ao", "q25ap", "q25aq", "q25ar", "q25as", "q25at", "q25ba",
))
_READER: Final = "tools/vos/proofaudit.py"
# The replay predates Q45. Bind its two locks and support recipe as a unit.
# The support recipe changed only in the SHA-256 of the Rocq base lock.
_SUPPORT_RECIPE: Final = "tools/opam/sail-support-qualification.json"
_PRODUCER_FILES: Final = ("tools/opam/rocq.lock", "tools/opam/sail.lock", _SUPPORT_RECIPE)
_NATIVE_PRODUCER: Final = "1715026098fe017c677f843c4315ac6a3b48e9ab15d7280c7bdfdbf4cbf344c9"
_Q45_PRODUCER: Final = "fae9228ac9754fd91d6f201201bdde4cb86918071981a3e4ae895134e67e31f0"
# Each digest covers the entire path-to-SHA256 map. The native caller uses the
# default printing mode. The opt-in printer leaves that mode intact. The next
# revision isolates [requirement IDs](requirement_ids.py) without changing the
# pattern used by the [proof citation reader](proofcites.py). Sharing indexed
# sentences changes only precompile scans. Gating `coinductive_forms` in
# `precompile_refusals` on `proofenv.ROCQ_VERSION != "9.3.1"` preserves locked
# Rocq 9.3.0. The [oracle reader](proofaudit.py#oracle_kernel_context) accepts
# Rocq 9.1's shorter summary. The [caller reader](proofaudit.py#kernel_context)
# still requires the indices section, with the same theory and unsafe checks.
_NATIVE_READERS: Final = "fef09e1bb2056ad1e696a65d0074c0cef5da4bb2022a29deea1a34298ed83396"
_OPT_IN_READERS: Final = "5a0a3bd7b0a4ed0abbda567200b8f93371a1a769fe5f0e501bcdb5d4db002d82"
_ISOLATED_READERS: Final = "1e5c29e384fc3d8525168ff18955d4230a05a60dab0704d158c68d81d30b4be7"
_INDEXED_READERS: Final = "9ad5165f8ed34446b01211d0bef5e73d772c86046f9d63721c51b0d243b056cd"
_COFIX_GUARD_READERS: Final = "405640bfe9dd7324dc230ebb341de247553a61ff0e939c85826d3a8d9a5e6706"
_ORACLE_READERS: Final = "ce4e5e6af4d0487057835044b31ea8fcabf06c82f7e2eef107f5ba30c4275564"
# Only the selected Rocq patch release in [proofenv](proofenv.py) changed.
_Q45_READERS: Final = "f3de18aa875b0532d7c4976a9ff21e996930a2f481dfd46ce260f6896043bbe6"
_COFIX_DRIVER: Final = "faca288d2371c3b5da5196ec7dddca1acea6f81a24f961bdf683467597364b74"
_EXECUTION_DRIVER: Final = "2669a23de5b705f9e6676dce7ae8e4645c0597f90d06a20372c9b06908b54bcd"
_SENTRY_DRIVER: Final = "dc97372c5dcd361c21f866de36f0a9d384ec5b989704d5eacba7052b03df5fde"
_ROUNDTRIP_DRIVER: Final = "431fb88b7aa595afbc553fd92f2567d4f328407e6f819b8c7fc288e99c1116e6"
_HANDOFF_DRIVER: Final = "3eb3b59704d1ab0deb4f931e03c4f379e3ef4656a99d68ba069be11df9d3d8fc"
# The schedule run used 19baf7a36, before sibling discovery and stricter copy receipt decoding.
_SCHEDULE_DRIVER: Final = "6ed54ccf8d57525cafc1ad0eecc75dea200ca3501a1688cd09f6b9303f6928b1"
_VERDICT_DRIVER: Final = "5ba30a06950cc985e68d6ab87e38758cb056391778a7932e4cfb58720e5a1e23"
_STORAGE_DRIVER: Final = "57fc24dbcfb6417d2086d7f8b914483159a2b58df7f17aa91c3d7fe971df6636"
_OWNER_DRIVER: Final = "ff2e2ebed9a6af971eb3278372587785dd4afac0ff610a7f66158d998e88dcb4"
_OPT_IN_DRIVER: Final = "ac225a9f90cb1a4dcc2e994c347736b9530cc1422eb834615dc86067af3433d0"
_ISOLATED_DRIVER: Final = "58cc97e6c53543f4b27c13fdbc5c5e329610218c9fbe6a40c8206e25fe7b3e30"
# The BF16 handoff used the indexed readers and the driver preserved at 1aba64d8b.
_INDEXED_DRIVER: Final = "0c603482a4f3b2e2f97a849b30b193cd0c90f67a3c8973cb0e44ba35be59e50f"
# The December 24 machine handoff ran the driver at 5724442f7 before the
# copy and packet verifiers learned to read the new HoldFast reports.
_DECEMBER_HANDOFF_DRIVER: Final = "0f60134633a3331aaf82b047f76bf96e04aadb7399f722afcdad9b54fc7a3d01"
_TESTS: Final = {
    "test_sail_emitter_qualification": "emitter-tests.log",
    "test_sail_tag_outcomes": "tag-outcomes-tests.log",
}
_HEX: Final = {40: re.compile(r"[0-9a-f]{40}"), 64: re.compile(r"[0-9a-f]{64}")}


class Q35ReceiptError(ValueError):
    """The retained Q35 receipt or an input it binds is inconsistent."""


def _require(condition: bool, label: str) -> None:
    if not condition:
        raise Q35ReceiptError(label)


def _hex(value: object, width: int) -> bool:
    return isinstance(value, str) and _HEX[width].fullmatch(value) is not None


def _path(root: Path, name: str, *, member: bool = False) -> Path:
    portable = PurePosixPath(name)
    _require(bool(name) and ":" not in name and "\\" not in name
             and not portable.is_absolute() and ".." not in portable.parts,
             f"unsafe Q35 evidence path {name!r}")
    path = root / name
    _require(path.resolve().is_relative_to(root.resolve()) and (record_exists(path) if member else path.is_file()),
             f"missing or escaping Q35 evidence path {name!r}")
    return path


def _json(raw: bytes, label: str) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    _require(isinstance(value, dict), f"{label}: expected JSON object")
    return cast(dict[str, Any], value)


class _Bundle:
    """Read only manifest-bound decoded and stored bytes from a retained bundle."""

    def __init__(self, evidence: Path, relative: str, expected_sha: str) -> None:
        self.path = _path(evidence, relative)
        raw = self.path.read_bytes()
        _require(_hex(expected_sha, 64) and receipts.digest_bytes(raw) == expected_sha,
                 f"Q35 manifest digest mismatch: {relative}")
        self.files = _json(raw, relative)["files"]
        _require(isinstance(self.files, dict) and bool(self.files),
                 f"Q35 manifest files missing: {relative}")

    def member(self, name: str) -> bytes:
        info = self.files[name]
        _require(info["path"] == name, f"Q35 member path differs: {name}")
        raw = read_record(_path(self.path.parent, name, member=True))
        if info["encoding"] == "gzip":
            _require(len(raw) == info["stored_bytes"]
                     and receipts.digest_bytes(raw) == info["stored_sha256"],
                     f"Q35 stored member identity differs: {name}")
            raw = gzip.decompress(raw)
        else:
            _require(info["encoding"] == "identity", f"Q35 member encoding differs: {name}")
        _require(len(raw) == info["bytes"] and receipts.digest_bytes(raw) == info["sha256"],
                 f"Q35 member identity differs: {name}")
        return raw

    def document(self, name: str) -> dict[str, Any]:
        return _json(self.member(name), name)


def _inventory_digest(record: Mapping[str, object]) -> str:
    return receipts.digest_bytes(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())


def verify_caller_inputs(root: Path, recorded: Mapping[str, str]) -> dict[str, Any]:
    """Check the historical caller inventory and return the verified support recipe."""
    _require(set(_PRODUCER_FILES) <= recorded.keys(), "Q35 producer inventory incomplete")
    original = {name: recorded[name] for name in _PRODUCER_FILES}
    _require(_inventory_digest(original) == _NATIVE_PRODUCER, "Q35 native producer differs")
    recipe = _path(root, _SUPPORT_RECIPE).read_bytes()
    live = {name: receipts.digest_bytes(recipe) if name == _SUPPORT_RECIPE else receipts.digest(_path(root, name))
            for name in _PRODUCER_FILES}
    _require(_inventory_digest(live) == _Q45_PRODUCER, "Q35 live caller input differs: producer locks or recipe")
    for path, expected in recorded.items():
        if path not in _PRODUCER_FILES:
            _require(receipts.digest(_path(root, path)) == expected, f"Q35 live caller input differs: {path}")
    return _json(recipe, _SUPPORT_RECIPE)


def verify_reader_sources(root: Path, recorded: Mapping[str, str]) -> dict[str, str]:
    """Check the native caller's exact source transition and return the live manifest."""
    live = {name: receipts.digest(_path(root, name))
            for name in python_dependencies.sources(root, (_READER,))}
    if live != recorded:
        _require(_inventory_digest(recorded) == _NATIVE_READERS
                 and _inventory_digest(live) in {
                     _OPT_IN_READERS, _ISOLATED_READERS, _INDEXED_READERS, _COFIX_GUARD_READERS,
                     _ORACLE_READERS, _Q45_READERS,
                 },
                 "Q35 live proof reader closure differs")
    return live


def _caller(root: Path, evidence: Path, report: Mapping[str, Any]) -> dict[str, Any]:
    closure = importlib.import_module("sail-tag-outcomes.canonical_closure")
    bundle = _Bundle(evidence, f"{_CALLER}/manifest.json", _CALLER_SHA)
    _require(report["caller_replay_manifest_sha256"] == _CALLER_SHA,
             "Q35 caller manifest is not the retained native anchor")
    native = bundle.document("report.json")
    inputs = bundle.document("inputs.json.gz")
    assumptions = bundle.document("assumptions.json.gz")
    kernel = bundle.document("kernel-check.json")
    installed = bundle.document("installed-comparison.json")
    recipe_rel = "tools/sail-tag-outcomes/candidate.json"
    recipe = _json(_path(root, recipe_rel).read_bytes(), recipe_rel)
    frozen = recipe["frozen_canonical_conservativity_manifest"]
    bound_files = {
        "driver_sha256": "tools/sail-tag-outcomes/canonical_closure.py",
        "candidate_recipe_sha256": recipe_rel,
        "support_recipe_sha256": _SUPPORT_RECIPE,
        "canonical_diagnostic_manifest_sha256": closure.CANONICAL_DIAGNOSTIC_MANIFEST_REL,
        "canonical_callers_manifest_sha256": closure.CANONICAL_CALLERS_MANIFEST_REL,
        "frozen_canonical_conservativity_manifest_sha256": frozen["path"],
        "tag_interpreter_source_sha256": "tools/sail-tag-outcomes/TagInterpreter.v",
        "tag_conservativity_source_sha256": "tools/sail-tag-outcomes/TagConservativity.v",
        "canonical_bridge_source_sha256": closure.CANONICAL_BRIDGE_REL,
        "canonical_tag_conservativity_source_sha256": "tools/sail-tag-outcomes/CanonicalTagConservativity.v",
    }
    checked = {path: inputs[key] for key, path in bound_files.items()}
    checked.update(native["private_replay"]["verifiedos_producer_lock_sha256"])
    verify_caller_inputs(root, checked)

    recorded_readers = inputs["reading_sources_sha256"]
    readers = verify_reader_sources(root, recorded_readers)
    reported = report["current_reader_sources_sha256"]
    retained_reading = {
        _BF16_HANDOFF_REVISION: (_INDEXED_DRIVER, _INDEXED_READERS, "indexed"),
        _VECTOR_HANDOFF_REVISION: (_DECEMBER_HANDOFF_DRIVER, _INDEXED_READERS, "indexed"),
        _COFIX_HANDOFF_REVISION: (_COFIX_DRIVER, _COFIX_GUARD_READERS, "cofix"),
        holdfast_handoff_census.PACKET_EXECUTION_REVISION: (_EXECUTION_DRIVER, _Q45_READERS, "linked execution"),
        holdfast_handoff_census.SENTRY_REVISION: (_SENTRY_DRIVER, _Q45_READERS, "sentry"),
        holdfast_handoff_census.ROUNDTRIP_REVISION: (_ROUNDTRIP_DRIVER, _Q45_READERS, "caller round trip"),
        holdfast_handoff_census.HANDOFF_REVISION: (_HANDOFF_DRIVER, _Q45_READERS, "callback"),
        holdfast_handoff_census.SCHEDULE_REVISION: (_SCHEDULE_DRIVER, _Q45_READERS, "schedule"),
        holdfast_handoff_census.VERDICT_REVISION: (_VERDICT_DRIVER, _Q45_READERS, "verdict"),
        holdfast_handoff_census.STORAGE_REVISION: (_STORAGE_DRIVER, _Q45_READERS, "storage"),
        holdfast_handoff_census.OWNER_REVISION: (_OWNER_DRIVER, _Q45_READERS, "owner"),
    }.get(report["holdfast"]["revision"])
    if retained_reading is not None:
        driver, inventory, label = retained_reading
        _require(report["driver_sha256"] == driver and _inventory_digest(reported) == inventory,
                 f"Q35 recorded current readers differ from the {label} handoff or its driver")
    if reported != readers:
        transition = report["driver_sha256"], _inventory_digest(reported), _inventory_digest(readers)
        _require(transition in {
            (_OPT_IN_DRIVER, _OPT_IN_READERS, _ISOLATED_READERS),
            (_ISOLATED_DRIVER, _ISOLATED_READERS, _INDEXED_READERS),
            (_INDEXED_DRIVER, _INDEXED_READERS, _COFIX_GUARD_READERS),
            (_DECEMBER_HANDOFF_DRIVER, _INDEXED_READERS, _COFIX_GUARD_READERS),
            (_COFIX_DRIVER, _COFIX_GUARD_READERS, _ORACLE_READERS),
            (_COFIX_DRIVER, _COFIX_GUARD_READERS, _Q45_READERS),
        }, "Q35 recorded current readers differ")
    elif retained_reading is None:
        _require(report["driver_sha256"] == receipts.digest(_path(root, report["driver_path"])),
                 "Q35 recorded current readers differ from the live driver")
    closure.verify_frozen_canonical_closure(
        _path(root, frozen["path"]), frozen["sha256"], assumptions, kernel, installed,
    )
    targets = list(closure.KERNEL_CHECK_MODULES)
    axioms = sorted(closure.EXPECTED_CANONICAL_FP_AXIOMS)
    # The register, already an executable input, owns the list and its review act.
    # The historical report predates this disposition; do not copy its stale status.
    register_text = _path(root, register.REGISTER).read_text(encoding="utf-8")
    entries = re.findall(r"^\*\*R-06-011\*\* IS: [^\n]+$", register_text, re.MULTILINE)
    _require(len(entries) == 1 and
             sorted(f"rv64d.{name}" for name in re.findall(r"`(riscv_[A-Za-z0-9_]+)`", entries[0])) == axioms,
             "Q35 R-06-011 classified canonical FP axiom names differ")
    closed = assumptions["total_declarations"]
    _require(kernel["target_modules"] == targets and kernel["expected_axioms"] == axioms,
             "Q35 native kernel target or exact classified FP closure differs")
    inventory = bundle.files["inputs.json.gz"]["sha256"]
    retained = {
        "bound_input_inventory": inventory,
        "checkout_sha256": checked,
        "reader_sources_sha256": recorded_readers,
        "historical_closed_declarations": closed,
        "historical_recursive_kernel_targets": targets,
        "historical_recursive_kernel_axioms": axioms,
    }
    private = {
        "status": "reused",
        "bound_input_inventory": inventory,
        "whole_term_module_count": len(inputs["whole_term_files"]),
        "support_module_count": len(inputs["canonical_support_modules"]),
        "stdpp_file_count": len(inputs["stdpp_sha256"]),
        "reader_source_count": len(recorded_readers),
        "closed_declaration_count": closed,
        "kernel_targets": targets,
        "recursive_kernel_axioms": axioms,
    }
    _require(report["retained_caller_replay"] == retained, "Q35 retained caller identity differs")
    _require(report["private_replay"] == private, "Q35 private replay inventory or closure differs")

    # Reuse only audited historical identities; no claim is made about live native .vo files.
    return {"native_report": native, "private": private}


def _preflight_digest(preflight: Mapping[str, object]) -> str:
    """Bind the complete preflight except the machine-specific checkout path."""
    _require(isinstance(preflight["checkout"], str) and bool(preflight["checkout"]),
             "Q35 recorded emitter preflight lacks a checkout")
    return _inventory_digest({k: v for k, v in preflight.items() if k != "checkout"})


def _sequential_pair(
    evidence: Path, historical: _Bundle, model: Mapping[str, Any], directory: str, digest: str,
) -> dict[str, Any]:
    """Bind both C++ emissions to the specified model and reviewed plugin populations."""
    pair = _Bundle(evidence, f"{directory}/manifest.json", digest)
    _require(set(pair.files) == {"stock.json", "patched.json", "comparison.json", "driver.txt.gz"},
             "Q35 sequential pair member inventory differs")
    pair.member("driver.txt.gz")
    comparison = pair.document("comparison.json")
    prior = historical.path.read_bytes()
    _require(comparison["prior_manifest"] == {"bytes": len(prior), "sha256": receipts.digest_bytes(prior)},
             "Q35 sequential pair predecessor differs")
    inputs = comparison["sources"]
    inventory = inputs["sources"]
    sources = rocqterm.manifest(inventory["sha256"])
    _require(sources == inventory and sources["files"] == model["sources_files"]
             and sources["aggregate"] == model["sources_aggregate"], "Q35 sequential pair Sail sources differ")
    for key, path in (("configuration", "model/config/verifiedos.json"),
                      ("project_file", "model/model/riscv.sail_project"),
                      ("target_cmake", "model/model/CMakeLists.txt")):
        _require(inputs[key] == {"path": path, "sha256": model[f"{key}_sha256"]},
                 f"Q35 sequential pair {key} differs")
    _require(comparison["status"] == "identical" and set(comparison["comparisons"]) == set(_OUTPUTS)
             and all(comparison["comparisons"][key] is True for key in _OUTPUTS),
             "Q35 sequential pair comparison differs")

    results = {}
    for label in ("stock", "patched"):
        previous = historical.document(f"{label}.json")
        emission = pair.document(f"{label}.json")
        _require(emission["mode"] == label and emission["status"] == "complete"
                 and type(emission["exit"]) is int and emission["exit"] == 0,
                 f"Q35 sequential {label} execution differs")
        _require(emission["toolchain"] == previous["toolchain"], f"Q35 sequential {label} toolchain differs")
        # Only the three per-run output paths can change. The mode directory
        # keeps the solver caches and generated files separate.
        command = previous["argv"].copy()
        actual = emission["argv"]
        _require(isinstance(actual, list) and len(actual) == len(command) and all(isinstance(arg, str) for arg in actual)
                 and actual.count("--dsequential") == actual.count("--cpp") == 1,
                 f"Q35 sequential {label} command differs")
        prefix = command.index("-o") + 1
        output = PurePosixPath(actual[prefix]).parent
        _require(output.is_absolute() and ".." not in output.parts and output.name == label
                 and actual[prefix] != command[prefix],
                 f"Q35 sequential {label} output directory differs")
        for option, name in (("-o", "sail_riscv_model"), ("--output-schema", "sail_riscv_config_schema.json"),
                             ("--memo-z3-path", "smt-cache")):
            command[command.index(option) + 1] = str(output / name)
        _require(actual == command, f"Q35 sequential {label} command differs")
        outputs = emission["outputs"]
        _require(set(outputs) == set(_OUTPUTS) and all(
            type(item["bytes"]) is int and item["bytes"] > 0 and _hex(item["sha256"], 64)
            for item in outputs.values()), f"Q35 sequential {label} output inventory differs")
        results[label] = outputs
    _require(results["stock"] == results["patched"], "Q35 sequential pair generated outputs differ")
    return {"manifest_sha256": digest, "outputs": results["stock"]}


def _emulator(
    root: Path, evidence: Path, report: Mapping[str, Any], profile_sha256: str, stage0_preflight: str,
) -> dict[str, Any]:
    live = emitter.preflight_checkout(root)
    actual = report["emitter_preflight"]
    live_digest = _preflight_digest(live)
    recorded_digest = _preflight_digest(actual)
    revision = report["holdfast"]["revision"]
    handoffs = {
        _PRE_BF16_REVISION: ("Stage 0", stage0_preflight),
        _BF16_HANDOFF_REVISION: ("BF16", _BF16_PREFLIGHT),
        _VECTOR_HANDOFF_REVISION: ("vector and WFI", _VECTOR_PREFLIGHT),
        _COFIX_HANDOFF_REVISION: ("IO", _IO_PREFLIGHT),
    }
    if revision in handoffs:
        label, expected_digest = handoffs[revision]
        _require(recorded_digest == expected_digest,
                 f"Q35 recorded emitter preflight differs from the historical {label} handoff")
        _require(live_digest == _CURRENT_PREFLIGHT and recorded_digest != live_digest,
                 "Q35 live emitter preflight differs from the reviewed test refresh")
    else:
        _require(recorded_digest == live_digest, "Q35 recorded emitter preflight differs from live checkout")
    model = cast(Mapping[str, Any], live["model_inputs"])
    _require(isinstance(model, dict)
             and model["configuration_sha256"] == actual["model_inputs"]["configuration_sha256"] == profile_sha256,
             "Q35 current configuration differs from cross-bundle profile")
    prior = _Bundle(evidence, f"{_EMULATOR}/manifest.json", _EMULATOR_SHA).document("emulator-identity.json")
    pair = _Bundle(evidence, f"{_PAIR}/manifest.json", prior["retained_manifest_sha256"])
    pair_inputs = {current: prior[historical] for current, historical in (
        ("sources_aggregate", "retained_source_aggregate"),
        ("configuration_sha256", "retained_configuration_sha256"),
        ("project_file_sha256", "retained_project_sha256"),
    )}
    _require(report["emulator_pair_model_inputs"] == pair_inputs
             and pair_inputs["configuration_sha256"] == profile_sha256,
             "Q35 historical emulator inputs differ")
    _require(report["emulator_pair"] == prior["populations"]
             and set(prior["populations"]) == {"stock", "patched"},
             "Q35 historical emulator identities differ")
    comparison = pair.document("comparison.json")
    _require(comparison["status"] == "identical" and comparison["comparisons"] == dict.fromkeys(_OUTPUTS, True),
             "Q35 historical emulator output comparison differs")
    output_identities = {}
    for label, population in prior["populations"].items():
        name = f"{label}.json"
        _require(population["flags_source"] == name and population["verdict"] == "matches"
                 and population["toolchain_differences"] == []
                 and pair.files[name]["sha256"] == population["retained_receipt_sha256"],
                 f"Q35 retained {label} emulator verdict or receipt differs")
        emission = pair.document(name)
        _require(emission["status"] == "complete" and emission["exit"] == 0
                 and "--dsequential" in emission["argv"],
                 f"Q35 historical {label} emulator execution differs")
        output_identities[label] = emission["outputs"]
        toolchain = emission["toolchain"]
        _require(toolchain["sail"]["sha256"] == population["sail_sha256"]
                 and toolchain["z3"]["sha256"] == population["solver_sha256"]
                 and toolchain["library"]["aggregate"] == population["library_aggregate"]
                 and {item["path"]: item["sha256"] for item in toolchain["loaded_plugins"]}
                 == population["plugins"],
                 f"Q35 retained {label} emulator tool identity differs")
    _require(output_identities["stock"] == output_identities["patched"],
             "Q35 historical emulator generated outputs differ")
    if revision == _BF16_HANDOFF_REVISION:
        _sequential_pair(evidence, pair, actual["model_inputs"], _BF16_PAIR, _BF16_PAIR_SHA)
    elif revision == _VECTOR_HANDOFF_REVISION:
        _sequential_pair(evidence, pair, actual["model_inputs"], _VECTOR_PAIR, _VECTOR_PAIR_SHA)
    elif revision == _COFIX_HANDOFF_REVISION:
        _sequential_pair(evidence, pair, actual["model_inputs"], _IO_PAIR, _IO_PAIR_SHA)
    current_pair = _sequential_pair(evidence, pair, model, _CURRENT_PAIR, _CURRENT_PAIR_SHA)
    return {"current_model_inputs": model, "handoff_model_inputs": actual["model_inputs"],
            "handoff_preflight_matches_live": recorded_digest == live_digest,
            "current_sequential_pair": current_pair,
            "stage0_preflight_matches_live": stage0_preflight == live_digest,
            "historical_model_inputs": pair_inputs,
            "historical_populations": sorted(prior["populations"])}


def _continuity(
    report: Mapping[str, Any], previous: Mapping[str, Any], native: Mapping[str, Any],
    revision: str, previous_revision: str,
) -> list[str]:
    holdfast = report["holdfast"]
    _require(holdfast["revision"] == revision and holdfast["previous_revision"] == previous_revision
             and previous["holdfast"]["revision"] == previous_revision,
             "Q35 HoldFast revision continuity differs")
    contracts = holdfast["producer_contracts"]
    prior = previous["holdfast"]["producer_contracts"]
    anchor = native["holdfast"]["producer_contracts"]
    _require(set(contracts) == set(prior) == set(anchor) == _PRODUCERS,
             "Q35 producer contract inventory differs")
    for name, entry in contracts.items():
        _require(set(entry) == {"before_sha256", "after_sha256", "producer_clauses_sha256", "non_contract_changed"}
                 and all(_hex(entry[key], 64) for key in ("before_sha256", "after_sha256", "producer_clauses_sha256"))
                 and entry["before_sha256"] == prior[name]["after_sha256"]
                 and entry["producer_clauses_sha256"] == prior[name]["producer_clauses_sha256"]
                 == anchor[name]["producer_clauses_sha256"]
                 and entry["non_contract_changed"] is (entry["before_sha256"] != entry["after_sha256"]),
                 f"Q35 producer contract identity differs: {name}")
    files = holdfast["consumer_files"]
    old_files = previous["holdfast"]["consumer_files"]
    prior_owners = holdfast_pin.q35_source_producers(previous_revision)
    current_owners = holdfast_pin.q35_source_producers(revision)
    owners = prior_owners | current_owners
    _require(owners <= files.keys() and prior_owners <= old_files.keys(), "Q35 producer source inventory is incomplete")
    for path, identity in files.items():
        _require(set(identity) == {"before", "after"}
                 and all(value is None or _hex(value, 40) for value in identity.values())
                 and (identity["before"] is not None or identity["after"] is not None)
                 and (path not in owners or (
                     (identity["before"] is not None) == (path in prior_owners)
                     and (identity["after"] is not None) == (path in current_owners)
                     and (path not in prior_owners or identity["before"] == old_files[path]["after"]))),
                 f"Q35 producer source continuity differs: {path}")
    changed = sorted(path for path in owners if files[path]["before"] != files[path]["after"])
    _require(changed == holdfast["changed_producer_files"], "Q35 changed producer source inventory differs")
    # Historical stop clauses are retained as received, not a current PLAN disposition.
    for key in ("q25am_start", "q25ao_start", "q35p_next_input"):
        _require(report[key] == native[key], f"Q35 historical prerequisite text differs: {key}")
    return sorted(contracts)


def _packet_source_changes(
    evidence: Path, pin: Mapping[str, Any], files: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare Git additions, removals and changes with both independent packet source inventories."""
    revision, prior = pin["revision"], pin["previous_revision"]
    previous = [item for item in pin["historical_replays"]
                if item["kind"] == "q25ba" and item["revision"] == prior]
    _require(len(previous) == 1, "Q35 requires one preceding packet manifest")
    closures = []
    for entry, expected in ((previous[0], prior), (pin["replays"]["q25ba"], revision)):
        bundle = _Bundle(evidence, entry["path"], entry["sha256"])
        comparison = bundle.document("comparison.json")
        _require(comparison["producer_revision"] == expected, "Q35 packet comparison revision differs")
        if expected == revision:
            _require(comparison["previous_revision"] == prior
                     and comparison["previous_manifest_sha256"] == previous[0]["sha256"],
                     "Q35 packet predecessor differs")
        if comparison.get("replay_mode") == "reused":
            # A baseline handoff describes the baseline tree, not the tree that reused it.
            _require("verifiedos-handoff.json.gz" not in bundle.files and "reused_from" in comparison,
                     "Q35 packet baseline reuse is inconsistent")
            return {"status": "unavailable_for_reused_packet_replay"}
        handoff = bundle.document("verifiedos-handoff.json.gz")
        closure = handoff["source_closure"]
        _require(handoff["git_revision"] == expected and isinstance(closure, dict) and bool(closure)
                 and all(_hex(digest, 64) for digest in closure.values()), "Q35 packet source inventory differs")
        closures.append(closure)
    before, after = closures
    changed = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
    owners = holdfast_pin.q35_source_producers(prior) | holdfast_pin.q35_source_producers(revision)
    _require(files.keys() == owners | changed, "Q35 consumer paths differ from packet source changes")
    for path, identity in files.items():
        _require((identity["before"] is not None) == (path in before)
                 and (identity["after"] is not None) == (path in after)
                 and (identity["before"] != identity["after"]) == (path in changed),
                 f"Q35 consumer change differs from packet source inventories: {path}")
    return {"status": "matched", "added": len(after.keys() - before.keys()),
            "removed": len(before.keys() - after.keys()), "changed_paths": len(changed)}


def _stage0_term(
    root: Path, pin: Mapping[str, Any], profile_sha256: str, axioms: list[str], entry: Mapping[str, Any],
) -> str:
    """Join Stage 0 objects to their own handoff, the live profile and the classified kernel context."""
    from vos import q35d

    evidence = root / holdfast_pin.EVIDENCE_REL
    term = _Bundle(evidence, f"{q35d.CANONICAL}/manifest.json", q35d.CANONICAL_SHA)
    binding = term.document("current-input-binding.json")
    history = [item for item in pin["historical_replays"]
               if item["kind"] == "q35" and item["revision"] == binding["holdfast_revision"]]
    _require(len(history) == 1 and binding["holdfast_revision"] == entry["holdfast_pin"],
             "Q35d historical handoff revision differs")
    anchor = _Bundle(evidence, history[0]["path"], history[0]["sha256"])
    raw = anchor.member("report.json")
    _require(receipts.digest_bytes(raw) == binding["q35_report_sha256"]
             and binding["generation_and_preflight_match"] is binding["stage_0_input_ready"] is True
             and binding["production_qualification"] is False, "Q35d historical preflight differs")
    preflight = _json(raw, "Q35d historical handoff")["emitter_preflight"]
    generation = term.document("candidate-generation.json")
    compile_result = term.document("compile-result.json")
    closure = term.document("closure-reading.json")
    for name in ("candidate-generation", "compile-result", "closure-reading"):
        _require(binding[name.replace("-", "_") + "_sha256"] == term.files[f"{name}.json"]["sha256"],
                 f"Q35d canonical input differs: {name}")
    inputs = generation["inputs"]
    _require(inputs["configuration"]["sha256"] == profile_sha256
             and binding["model_inputs"] == preflight["model_inputs"] == {
        "configuration_sha256": inputs["configuration"]["sha256"],
        "project_file_sha256": inputs["project_file"]["sha256"],
        "sources_aggregate": inputs["sources"]["aggregate"],
        "sources_files": inputs["sources"]["files"],
        "target_cmake_sha256": inputs["target_cmake"]["sha256"],
    }, "Q35d model inputs differ from the historical preflight or live profile")
    _require(entry["private_term_generation"]["sha256"] == binding["candidate_generation_sha256"]
             == compile_result["candidate_generation_sha256"]
             and compile_result["rocq_sha256"] == entry["prover"]["sha256"]
             and compile_result["production_qualification"] is False, "Q35d compiler input differs")
    results = compile_result["results"]
    sources = {PurePosixPath(item["source"]["path"]).name: item["source"]["sha256"] for item in results}
    expected = {name: item["sha256"] for name, item in generation["outputs"].items()}
    expected["riscv_extras.v"] = receipts.digest(_path(root, "model/handwritten_support/riscv_extras.v"))
    kernel = closure["kernel_check"]
    files = [item[field] for item in results for field in ("source", "object")]
    _require(sources == expected and len(results) == len(expected) and all(item["exit"] == 0 for item in results)
             and [item["object"] for item in results] == closure["compiled_objects"]
             and [*files, kernel["stderr"]] == entry["private_term_files"], "Q35d compiled term differs")
    context = term.member("kernel-context.txt")
    _require(kernel["exit"] == 0 and receipts.digest_bytes(context) == kernel["stderr"]["sha256"]
             and closure["kernel_context_matches_retained"] is closure["stage_0_input_ready"] is True
             and closure["production_qualification"] is False
             and sorted(proofaudit.kernel_context(context.decode("utf-8"))) == closure["recursive_kernel_axioms"]
             == sorted("rv64d." + name for name in generation["axioms"]["names"]) == axioms,
             "Q35d recursive kernel context differs")
    return _preflight_digest(preflight)


def _stage0(
    root: Path, pin: Mapping[str, Any], profile_sha256: str, axioms: list[str],
) -> dict[str, Any]:
    """Rebuild the staged source and interpret the recorded returns without running the prover."""
    from vos import q35d

    evidence = root / holdfast_pin.EVIDENCE_REL
    probe = _Bundle(evidence, f"{q35d.ENTRY}/manifest.json", q35d.ENTRY_SHA)
    entry = probe.document("report.json")
    preflight = _stage0_term(root, pin, profile_sha256, axioms, entry)
    for name, field in (("entry-probe.v.txt", "probe_source"), ("byte-binding.json", "byte_binding"),
                        ("probe.stdout.txt", "stdout"), ("probe.stderr.txt", "stderr")):
        _require(receipts.digest_bytes(probe.member(name)) == entry[field]["sha256"],
                 f"Q35d entry input differs: {name}")
    run = _Bundle(evidence, f"{_RETURNS}/manifest.json", _RETURNS_SHA)
    report = run.document("report.json")
    _require(set(run.files) == {"Stage0.v.txt", "report.json", "stdout.txt", "stderr.txt", "usage.txt"}
             and report["scope"] == "Q35d Stage 0 private canonical reduction"
             and report["entry_manifest_sha256"] == q35d.ENTRY_SHA
             and report["canonical_manifest_sha256"] == q35d.CANONICAL_SHA
             and report["holdfast_revision"] == entry["holdfast_pin"] and report["prover"] == entry["prover"],
             "Q35d reduction provenance differs")
    # The [reduction](q35d.py#stage) copies the objects into its work directory.
    # Only that directory supplies the unqualified modules in this invocation.
    flags = entry["compiled_probe_argv"][:-1]
    old_term = str(PurePosixPath(entry["private_term_files"][0]["path"]).parent)
    start = flags.index(old_term) - 1
    _require(flags[start:start + 6] == ["-R", old_term, "", "-R", entry["tool_cwd"], ""],
             "Q35d probe load paths differ")
    flags[start:start + 6] = ["-R", report["work"], ""]
    _require(PurePosixPath(report["work"]).is_absolute() and report["argv"] == [
        "timeout", "-k", "5", str(q35d.LIMIT_SECONDS), "/usr/bin/time", "-f", "%e %M", "-o", "usage.txt",
        *flags, "Stage0.v",
    ], "Q35d reduction command differs")
    # Bind both complete inventories across the CheriAsm update. [Rendering](q35d.py#render)
    # also compares the kernel ELF, function extents, site words and resulting Gallina bytes.
    live = {name: receipts.digest(_path(root, name)) for name in q35d.SOURCES}
    _require(_inventory_digest(report["sources_sha256"])
             == "9aad895485d324a7bd493d178901fcd41eab53cfb9654a6c1eb20f90c852ea93"
             and _inventory_digest(live) == "1b5572ab95e9363774db0f91f690ab99d20058627b8d63981750c5c794bd1b18",
             "Q35d live reduction inputs differ")
    _require(q35d.render(root, probe).encode() == run.member("Stage0.v.txt"), "Q35d reduction source differs")
    _require(report["production_qualification"] is report["function_contracts_proved"] is False
             and report["signed_image_bytes_independently_matched"] is False
             and type(report["exit"]) is int and report["exit"] == 0 and not run.member("stderr.txt"),
             "Q35d reduction status differs")
    seconds, peak = run.member("usage.txt").split()
    _require(type(report["elapsed_seconds"]) is float and type(report["peak_rss_kib"]) is int
             and 0 < float(seconds) == report["elapsed_seconds"] <= q35d.LIMIT_SECONDS
             and 0 < int(peak) == report["peak_rss_kib"] <= q35d.LIMIT_BYTES // 1024,
             "Q35d reduction resource measurement differs")
    cases = q35d.observations(run.member("stdout.txt"), probe)
    _require(json.dumps(cases, sort_keys=True) == json.dumps(report["cases"], sort_keys=True)
             and report["refusal_controls"] == ["NoPMA", "ShortText", "NoOffset", "DropStackTag"],
             "Q35d recorded returns or refusal controls differ")
    return {
        "manifest_sha256": _RETURNS_SHA, "holdfast_revision": entry["holdfast_pin"],
        "emitter_preflight_sha256": preflight,
        "cases": cases, "refusal_controls": report["refusal_controls"],
        "elapsed_seconds": float(seconds), "peak_rss_kib": int(peak),
        "production_qualification": False, "function_contracts_proved": False,
        "signed_image_bytes_independently_matched": False,
    }


def _verify(
    root: Path, pin: Mapping[str, Any], profile_sha256: str,
) -> dict[str, Any]:
    evidence = root / holdfast_pin.EVIDENCE_REL
    revision, previous_revision = pin["revision"], pin["previous_revision"]
    _require(_hex(revision, 40) and _hex(previous_revision, 40) and revision != previous_revision,
             "Q35 pin revisions differ from expected identities")
    active = pin["replays"]["q35"]
    bundle = _Bundle(evidence, active["path"], active["sha256"])
    _require(set(bundle.files) == {"report.json", *_TESTS.values()}, "Q35 active member inventory differs")
    report = bundle.document("report.json")
    _require(set(report) == {
        "schema", "scope", "driver_path", "driver_sha256", "verifiedos_revision",
        "previous_handoff_manifest_sha256", "caller_replay_manifest_sha256",
        "holdfast", "emitter_preflight", "emulator_pair", "emulator_pair_model_inputs",
        "current_reader_sources_sha256", "retained_caller_replay", "private_replay",
        "focused_tests", "controls", "q25am_start", "q25ao_start", "q35p_next_input",
    }, "Q35 active report inventory differs")
    _require(report["schema"] == "verifiedos-holdfast-q35-rebind/14"
             and report["scope"] == "checkout and native inputs"
             and report["driver_path"] == "tools/vos/holdfast_pin_replay.py"
             and _hex(report["driver_sha256"], 64) and _hex(report["verifiedos_revision"], 40),
             "Q35 report scope or producer identity differs")
    candidates = [entry for entry in pin["historical_replays"]
                  if entry["kind"] == "q35" and entry["revision"] == previous_revision]
    _require(len(candidates) == 1 and candidates[0]["sha256"] == report["previous_handoff_manifest_sha256"],
             "Q35 predecessor manifest identity differs")
    predecessor = _Bundle(evidence, candidates[0]["path"], candidates[0]["sha256"]).document("report.json")
    caller = _caller(root, evidence, report)
    contracts = _continuity(report, predecessor, caller["native_report"], revision, previous_revision)
    packet_changes = (_packet_source_changes(evidence, pin, report["holdfast"]["consumer_files"])
                      if holdfast_handoff_census.requires_packet_reconstruction(revision) else None)
    stage0 = _stage0(root, pin, profile_sha256, caller["private"]["recursive_kernel_axioms"])
    emulator = _emulator(root, evidence, report, profile_sha256, stage0["emitter_preflight_sha256"])
    _require(report["controls"] == {
        "stale_pin": {"verdict": "refused", "diagnostic": f"expected current HoldFast pin {revision}"},
        "changed_producer_clause": {"verdict": "refused", "diagnostic": "HoldFast producer contract changed: q25am"},
    }, "Q35 substitution/refusal controls differ")
    focused = report["focused_tests"]
    _require(set(focused) == set(_TESTS), "Q35 focused check inventory differs")
    for module, log in _TESTS.items():
        raw = bundle.member(log)
        match = re.fullmatch(
            rf"=== tests ===\nok {module}: ([1-9]\d*) case\(s\)\n"
            r"the tools behave as their tests hold them to\.\n", raw.decode("utf-8"),
        )
        _require(match is not None, f"Q35 focused check log is not a passing verdict: {module}")
        count = int(cast(re.Match[str], match)[1])
        _require(count >= caller["native_report"]["focused_tests"][module]["cases"]
                 and count >= predecessor["focused_tests"][module]["cases"],
                 f"Q35 focused check inventory shrank: {module}")
        _require(focused[module] == {"cases": count,
                                    "sha256": receipts.digest_bytes(raw)},
                 f"Q35 focused check receipt differs: {module}")
    return {
        "manifest_sha256": active["sha256"],
        "caller_manifest_sha256": _CALLER_SHA,
        "historical_private_replay": caller["private"],
        "historical_q35d_stage0": stage0,
        "emitter": emulator,
        "producer_contracts": contracts,
        "packet_source_changes": packet_changes,
        "focused_check_cases": {name: result["cases"] for name, result in focused.items()},
        "proof_replayed": False,
        "native_tools_replayed": False,
        "pending_hosted": ["Q35o-ii", "Q35q", "Q35n-ii"],
        "pending_production_machine_inputs": ["Q35p-ii", "Q35b-ii"],
        "f480_classification_landed": True,
        "production_qualified": False,
    }


def verify_active_q35(root: Path, pin: Mapping[str, Any], *, profile_sha256: str) -> dict[str, Any]:
    """Recheck retained machine inputs; do not imply production or fresh proof acceptance."""
    try:
        return _verify(root, pin, profile_sha256)
    except Q35ReceiptError:
        raise
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise Q35ReceiptError(f"invalid Q35 receipt or bound input: {error}") from error
