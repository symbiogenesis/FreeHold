# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for `vos.copy_q25bb_client` and its retained bundle."""

import copy
import hashlib
import json
import stat
import subprocess
import tempfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from tests.harness import TOOLS, Case, ensure
from vos import compiler_provenance
from vos import copy_q25bb_client as q25bb
from vos.retained_evidence import read_record

REPO_ROOT = TOOLS.parent
EVIDENCE_ROOT = REPO_ROOT / "docs/implementation/retained-evidence"
BUNDLE_F594585 = EVIDENCE_ROOT / "holdfast-q25bb-purecap-client-f594585-20261127"
BUNDLE_DIR = BUNDLE_F594585
F594585 = "f594585fed3430e7c385f661ff73e3d70a6b4762"
BUNDLE_74753BF = EVIDENCE_ROOT / "holdfast-q25bb-pin-74753bf-20261130"
PIN_74753BF = "74753bf5d1c0faf768459f15088efd2ac9c43bb1"


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _refuse(fn: Callable[[], object], expected: str) -> None:
    try:
        fn()
    except ValueError as exc:
        ensure(expected in str(exc), f"expected {expected!r} in refusal, got: {exc}")
        return
    raise AssertionError(f"expected ValueError containing {expected!r}")


def _check_manifest(bundle_dir: Path, expected_members: set[str]) -> None:
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    files = cast(dict[str, Any], manifest["files"])
    ensure(set(files.keys()) == expected_members, f"unexpected bundle members: {sorted(files)}")
    for name in expected_members:
        raw = read_record(bundle_dir / name)
        entry = cast(dict[str, Any], files[name])
        ensure(
            entry["bytes"] == len(raw) and entry["sha256"] == _sha256(raw),
            f"manifest mismatch for {name}",
        )


def _check_envelope_metrics(report: dict[str, Any], envelope: dict[str, Any]) -> None:
    ensure(report["verdict"] == "pass" and report["code"] == 0, f"unexpected verdict: {report}")
    ops = cast(dict[str, Any], envelope["operations"])
    ensure(ops["vos_copy_init_generation"]["call_count"] == 5, f"unexpected init_gen count: {ops}")
    ensure(ops["vos_copy_submit"]["call_count"] == 602, f"unexpected submit count: {ops}")
    ensure(ops["vos_copy_take"]["call_count"] == 593, f"unexpected take count: {ops}")
    ensure(
        ops["vos_copy_init_generation"]["stack_frame_bytes"]["peak"] == 32
        and ops["vos_copy_submit"]["stack_frame_bytes"]["peak"] == 240
        and ops["vos_copy_take"]["stack_frame_bytes"]["peak"] == 176,
        f"unexpected stack bounds: {ops}",
    )


def _retained_bundle_positive() -> None:
    _check_manifest(
        BUNDLE_DIR,
        {"report.json", "envelope.json", "controls.json", "native-parity.json", "driver.py.txt"},
    )
    ensure(
        _sha256(read_record(BUNDLE_DIR / "driver.py.txt"))
        == "4303a6681edff4de9dccb6beac5fbb9ec6dd80b2694c6c83303b2cb62b4f9fbe",
        "the archived replay retains its original driver identity",
    )

    report, envelope, controls = q25bb.validate_bundle_dir(BUNDLE_DIR, expected_revision=F594585)
    q25bb.validate_bundle_dir(BUNDLE_DIR, expected_revision=F594585, require_native_parity=False)
    _check_envelope_metrics(report, envelope)
    ctrl_map = cast(dict[str, Any], controls["controls"])
    ensure(
        len(ctrl_map) == 15
        and ctrl_map["mutated-payload-limit"]["code"] == 14
        and ctrl_map["mutated-snapshot-byte"]["code"] == 7
        and ctrl_map["mutated-suffix-clobber"]["code"] == 8
        and ctrl_map["mutated-refusal-output"]["code"] in (2, 6)
        and ctrl_map["mutated-stale-generation"]["code"] == 3
        and ctrl_map["mutated-duplicate-request"]["code"] == 5
        and ctrl_map["mutated-full-ring"]["code"] == 11
        and ctrl_map["mutated-too-small-dst"]["code"] == 6
        and ctrl_map["mutated-overlapping-views"]["code"] == 9
        and ctrl_map["mutated-narrow-arena-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-narrow-arena-cap"]["code"] == 284
        and ctrl_map["mutated-narrow-arena-cap"]["trap_cause"] == 28
        and ctrl_map["mutated-read-only-arena-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-read-only-arena-cap"]["code"] == 284
        and ctrl_map["mutated-read-only-arena-cap"]["trap_cause"] == 28
        and ctrl_map["mutated-untagged-arena-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-untagged-arena-cap"]["code"] == 284
        and ctrl_map["mutated-untagged-arena-cap"]["trap_cause"] == 28
        and ctrl_map["mutated-narrow-ring-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-narrow-ring-cap"]["code"] == 284
        and ctrl_map["mutated-narrow-ring-cap"]["trap_cause"] == 28
        and ctrl_map["mutated-read-only-ring-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-read-only-ring-cap"]["code"] == 284
        and ctrl_map["mutated-read-only-ring-cap"]["trap_cause"] == 28
        and ctrl_map["mutated-untagged-ring-cap"]["verdict"] == "trap"
        and ctrl_map["mutated-untagged-ring-cap"]["code"] == 284
        and ctrl_map["mutated-untagged-ring-cap"]["trap_cause"] == 28,
        f"unexpected negative control results: {ctrl_map}",
    )
    native_parity = json.loads(read_record(BUNDLE_DIR / "native-parity.json"))
    ensure(
        native_parity["all_parity_matched"] is True
        and native_parity["holdfast_revision"] == F594585
        and set(native_parity["parity_checks"].keys())
        == {native for native, _ in q25bb.PARITY_CASE_MAP},
        f"unexpected native parity record: {native_parity}",
    )


def _native_report_schema() -> None:
    report, envelope, controls = q25bb.validate_bundle_dir(BUNDLE_DIR)
    native = json.loads(read_record(BUNDLE_DIR / "native-parity.json"))["native_report"]
    native["schema"] = "holdfast-copy-trial-native/2"
    native["freehold_revision"] = native.pop("verifiedos_revision")
    parity = q25bb.build_native_parity_report(F594585, native, report["code"], controls["controls"])
    q25bb.validate_bundle(report, envelope, controls, parity)
    for mutation in (
        {"schema": "holdfast-copy-trial-native/1"},
        {"verifiedos_revision": q25bb.FROZEN_SOURCE_REVISION},
        {"freehold_revision": "0" * 40},
    ):
        wrong = parity | {"native_report": native | mutation}
        _refuse(lambda wrong=wrong: q25bb.validate_bundle(report, envelope, controls, wrong), "native parity")


def _pinned_snapshot() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-holdfast-copy-test-") as temporary:
        root = Path(temporary)
        repo = root / "holdfast"
        repo.mkdir()

        def git(*args: str) -> str:
            return subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", *args],
                                  check=True, capture_output=True, text=True, timeout=30).stdout.strip()

        git("init", "-q", "--object-format=sha1")
        ensure(q25bb._git_common_dir(repo) == (repo / ".git").resolve(),
               "Git supplies an absolute common directory")
        inputs = {
            q25bb.HOLDFAST_CLIENT_C: b"copy caller\n",
            q25bb.HOLDFAST_CLIENT_H: b"caller header\n",
            "tools/toolchain/cli/holdfast_copy_trial.py": b"native driver\n",
        }
        for relative, raw in inputs.items():
            origin = repo / relative
            origin.parent.mkdir(parents=True, exist_ok=True)
            origin.write_bytes(raw)
        git("add", "--", *inputs)
        git("-c", "user.name=Q25bb control", "-c", "user.email=control@example.invalid",
            "commit", "-qm", "frozen inputs")
        revision = git("rev-parse", "HEAD")
        for relative in inputs:
            (repo / relative).write_bytes(b"working-tree substitution\n")
        (repo / "tools/toolchain/substitute.py").write_bytes(b"untracked substitute\n")

        refused = root / "refused"
        _refuse(lambda: q25bb._holdfast_snapshot(repo, refused, "0" * 40), "differs from requested pin")
        ensure(not refused.exists(), "a pin mismatch stages no files")
        stage = root / "snapshot"
        ensure(q25bb._holdfast_snapshot(repo, stage, revision) == revision, "selected revision is bound")
        staged = {path.relative_to(stage).as_posix(): path.read_bytes()
                  for path in stage.rglob("*") if path.is_file()}
        ensure(staged == inputs, f"snapshot differs from the committed files: {staged!r}")

        blob = git("rev-parse", f"{revision}:{q25bb.HOLDFAST_CLIENT_C}")
        loose_object = repo / ".git" / "objects" / blob[:2] / blob[2:]
        loose_object.chmod(stat.S_IREAD | stat.S_IWRITE)
        loose_object.unlink()
        _refuse(lambda: q25bb._holdfast_snapshot(repo, root / "missing", revision), "missing HoldFast blob")
        size = len(inputs[q25bb.HOLDFAST_CLIENT_C])
        loose_object.write_bytes(zlib.compress(f"blob {size}\0".encode() + b"x" * size))
        _refuse(lambda: q25bb._holdfast_snapshot(repo, root / "corrupt", revision), "corrupt HoldFast blob")


def _wrapper_and_client_scoping() -> None:
    arena_bytes = q25bb.arena_bytes_for(4096)
    ensure(arena_bytes == 8197, f"expected 8197 arena bytes, got {arena_bytes}")
    ensure(q25bb.power_of_two_ceil(arena_bytes) == 16384, "expected 16384 power-of-two arena")

    pos_wrapper = q25bb.entry_wrapper(arena_bytes)
    ensure("li x31, 524288" in pos_wrapper and "li x31, 16384" in pos_wrapper, pos_wrapper)
    ensure("q25bb_arena +" not in pos_wrapper and "q25bb_ring +" not in pos_wrapper, pos_wrapper)
    ensure("candperm" not in pos_wrapper and "cgetaddr" not in pos_wrapper, pos_wrapper)

    narrow_wrapper = q25bb.entry_wrapper(arena_bytes, narrow_arena_by=1)
    ensure("li x31, q25bb_arena + 8188" in narrow_wrapper, narrow_wrapper)

    ro_wrapper = q25bb.entry_wrapper(arena_bytes, read_only_arena=True)
    ensure("andi x31, x31, -5" in ro_wrapper and "candperm c11, c11, x31" in ro_wrapper, ro_wrapper)

    untagged_wrapper = q25bb.entry_wrapper(arena_bytes, untagged_arena=True)
    ensure("cgetaddr x11, c11" in untagged_wrapper, untagged_wrapper)

    narrow_ring_wrapper = q25bb.entry_wrapper(arena_bytes, narrow_ring=True)
    ensure(
        f"li x31, q25bb_ring + {q25bb.RING_BYTES - 4096}" in narrow_ring_wrapper
        and "csetaddr c10, c10, x31" in narrow_ring_wrapper,
        narrow_ring_wrapper,
    )

    ro_ring_wrapper = q25bb.entry_wrapper(arena_bytes, read_only_ring=True)
    ensure(
        "cgetperm x31, c10" in ro_ring_wrapper
        and "andi x31, x31, -5" in ro_ring_wrapper
        and "candperm c10, c10, x31" in ro_ring_wrapper,
        ro_ring_wrapper,
    )

    untagged_ring_wrapper = q25bb.entry_wrapper(arena_bytes, untagged_ring=True)
    ensure("cgetaddr x10, c10" in untagged_ring_wrapper, untagged_ring_wrapper)

    _refuse(
        lambda: q25bb.entry_wrapper(arena_bytes, read_only_arena=True, untagged_arena=True),
        "at most one capability mutation",
    )
    _refuse(
        lambda: q25bb.entry_wrapper(arena_bytes, narrow_arena_by=1, read_only_ring=True),
        "at most one capability mutation",
    )
    _refuse(
        lambda: q25bb.entry_wrapper(arena_bytes, narrow_ring=True, untagged_ring=True),
        "at most one capability mutation",
    )

    sample_asm = "\n".join([
        "# header",
        ".text",
        ".globl vos_copy_payload_limit",
        "vos_copy_payload_limit:",
        "    bne x10, x0, .L100",
        ".L100:",
        "    cjalr cnull, cra, 0",
        ".text",
        ".globl holdfast_copy_trial",
        "holdfast_copy_trial:",
        "    call vos_copy_payload_limit",
        "    call vos_copy_init_generation",
        "    call vos_copy_submit",
        "    call vos_copy_take",
        "    j .L100",
        ".L100:",
        "    cjalr cnull, cra, 0",
        ".text",
        ".globl vos_copy_init_generation",
        "vos_copy_init_generation:",
        "    cjalr cnull, cra, 0",
        ".text",
        ".globl vos_copy_submit",
        "vos_copy_submit:",
        "    cjalr cnull, cra, 0",
        ".text",
        ".globl vos_copy_take",
        "vos_copy_take:",
        "    cjalr cnull, cra, 0",
        "",
    ])
    scoped = q25bb.prepare_client_assembly(sample_asm)
    ensure("__q25bb_client_vos_copy_payload_limit:" in scoped, scoped)
    ensure("call __q25bb_client_vos_copy_payload_limit" in scoped, scoped)
    ensure(".L__q25bb_client_100:" in scoped and ".L100" not in scoped, scoped)
    ensure("vos_copy_init_generation:" not in scoped, scoped)
    ensure("vos_copy_submit:" not in scoped, scoped)
    ensure("vos_copy_take:" not in scoped, scoped)
    ensure("call vos_copy_submit" in scoped, scoped)

    _refuse(
        lambda: q25bb.prepare_client_assembly(sample_asm.replace("vos_copy_take:", "other_fn:")),
        "mismatched function block header",
    )
    _refuse(
        lambda: q25bb.prepare_client_assembly(sample_asm.replace("holdfast_copy_trial", "other_entry")),
        "missing holdfast_copy_trial",
    )


def _mutated_report_refusals() -> None:
    report, envelope, controls = q25bb.validate_bundle_dir(BUNDLE_DIR)
    native_parity = json.loads(read_record(BUNDLE_DIR / "native-parity.json"))

    _refuse(lambda: q25bb.validate_bundle_dir(BUNDLE_DIR, expected_revision="0" * 40),
            "HoldFast revision differs from requested pin")
    bad_revision = {**native_parity, "holdfast_revision": "0" * 40}
    _refuse(lambda: q25bb.validate_bundle(report, envelope, controls, bad_revision),
            "HoldFast revision disagrees with target report")
    for filename, finding in (("q25bb-copy-client.c", "caller digests disagree"),
                              ("q25bb-copy-client.h", "caller digests disagree"),
                              ("copy_service_config.h", "prepared header digest differs")):
        wrong_input = copy.deepcopy(native_parity)
        wrong_input["native_report"]["inputs_sha256"][filename] = "0" * 64
        _refuse(lambda wrong_input=wrong_input: q25bb.validate_bundle(report, envelope, controls, wrong_input),
                finding)

    for key, bad_val in (
        ("qualified_producer", True),
        ("installed_entry", "vos_copy_submit"),
        ("production_admission", True),
        ("trial_acceptance", True),
    ):
        bad_report = copy.deepcopy(report)
        bad_report[key] = bad_val
        _refuse(
            lambda r=bad_report: q25bb.validate_bundle(r, envelope, controls, native_parity),
            f"report: {key}",
        )

    bad_source = copy.deepcopy(report)
    bad_source["prepared_source_sha256"] = "0" * 64
    _refuse(
        lambda: q25bb.validate_bundle(bad_source, envelope, controls, native_parity),
        "prepared_source_sha256",
    )

    bad_member = copy.deepcopy(envelope)
    bad_member["static_footprint"]["members"]["compiled C"]["sha256"] = "0" * 64
    _refuse(
        lambda: q25bb.validate_bundle(report, bad_member, controls, native_parity),
        "frozen 498127d6 build",
    )

    bad_verdict = copy.deepcopy(report)
    bad_verdict["verdict"] = "fail"
    _refuse(
        lambda: q25bb.validate_bundle(bad_verdict, envelope, controls, native_parity),
        "passing verdict",
    )

    bad_ctrl_trap = copy.deepcopy(controls)
    bad_ctrl_trap["controls"]["mutated-narrow-arena-cap"]["verdict"] = "fail"
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, bad_ctrl_trap, native_parity),
        "expected verdict 'trap'",
    )

    bad_ro_cause = copy.deepcopy(controls)
    bad_ro_cause["controls"]["mutated-read-only-arena-cap"]["trap_cause"] = 0
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, bad_ro_cause, native_parity),
        "expected CHERI trap cause 28",
    )

    bad_untagged_verdict = copy.deepcopy(controls)
    bad_untagged_verdict["controls"]["mutated-untagged-arena-cap"]["verdict"] = "pass"
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, bad_untagged_verdict, native_parity),
        "expected verdict 'trap'",
    )

    bad_overlap_code = copy.deepcopy(controls)
    bad_overlap_code["controls"]["mutated-overlapping-views"]["code"] = 0
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, bad_overlap_code, native_parity),
        "expected code in (9,)",
    )

    for ctrl_name, expected_code in (
        ("mutated-payload-limit", 14),
        ("mutated-stale-generation", 3),
        ("mutated-duplicate-request", 5),
        ("mutated-full-ring", 11),
        ("mutated-too-small-dst", 6),
    ):
        bad_ctrl_code = copy.deepcopy(controls)
        bad_ctrl_code["controls"][ctrl_name]["code"] = 0
        _refuse(
            lambda c=bad_ctrl_code: q25bb.validate_bundle(report, envelope, c, native_parity),
            f"expected code in ({expected_code},)",
        )

    for ring_trap in ("mutated-narrow-ring-cap", "mutated-untagged-ring-cap"):
        bad_ring_verdict = copy.deepcopy(controls)
        bad_ring_verdict["controls"][ring_trap]["verdict"] = "fail"
        _refuse(
            lambda c=bad_ring_verdict: q25bb.validate_bundle(report, envelope, c, native_parity),
            "expected verdict 'trap'",
        )

    bad_ring_ro_cause = copy.deepcopy(controls)
    bad_ring_ro_cause["controls"]["mutated-read-only-ring-cap"]["trap_cause"] = 0
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, bad_ring_ro_cause, native_parity),
        "expected CHERI trap cause 28",
    )

    missing_ctrl = copy.deepcopy(controls)
    del missing_ctrl["controls"]["mutated-suffix-clobber"]
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, missing_ctrl, native_parity),
        "expected all 15 negative controls",
    )

    bad_parity_exit = copy.deepcopy(native_parity)
    bad_parity_exit["parity_checks"]["tightened_payload_limit"]["native_exit"] = 1
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, controls, bad_parity_exit),
        "native/target exit mismatch",
    )

    bad_parity_flag = copy.deepcopy(native_parity)
    bad_parity_flag["all_parity_matched"] = False
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, controls, bad_parity_flag),
        "all_parity_matched must be True",
    )

    bad_parity_syntax = copy.deepcopy(native_parity)
    bad_parity_syntax["native_report"]["target_declarations_syntax_exit"] = 1
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, controls, bad_parity_syntax),
        "target_declarations_syntax_exit must be 0",
    )

    bad_parity_accept = copy.deepcopy(native_parity)
    bad_parity_accept["trial_acceptance"] = True
    _refuse(
        lambda: q25bb.validate_bundle(report, envelope, controls, bad_parity_accept),
        "native_parity: trial_acceptance",
    )


def _resource_evidence_refusals() -> None:
    report, envelope, controls = q25bb.validate_bundle_dir(BUNDLE_74753BF, expected_revision=PIN_74753BF)
    native_parity = json.loads(read_record(BUNDLE_74753BF / "native-parity.json"))
    wrong_source = {**report, "frozen_source_revision": "0" * 40}
    _refuse(lambda: q25bb.validate_bundle(wrong_source, envelope, controls, native_parity),
            "report: frozen_source_revision")
    wrong_source = {**envelope, "frozen_source_revision": "0" * 40}
    _refuse(lambda: q25bb.validate_bundle(report, wrong_source, controls, native_parity),
            "envelope: frozen_source_revision")

    op = envelope["operations"]["vos_copy_submit"]
    for metric, key, value, diagnostic in (
        ("stack_frame_bytes", "peak", 0, "stack_frame_bytes.peak disagrees"),
        ("stack_frame_bytes", "per_call", op["stack_frame_bytes"]["per_call"][:-1], "must cover every call"),
        ("stack_frame_bytes", "per_call", [None, *op["stack_frame_bytes"]["per_call"][1:]], "missing observation"),
        ("retired_instructions", "max", 0, "retired_instructions.max disagrees"),
        ("memory_writes", "total", True, "memory_writes.total disagrees"),
    ):
        wrong = copy.deepcopy(envelope)
        wrong["operations"]["vos_copy_submit"][metric][key] = value
        _refuse(lambda wrong=wrong: q25bb.validate_bundle(report, wrong, controls, native_parity), diagnostic)

    wrong = copy.deepcopy(envelope)
    wrong["operations"]["vos_copy_notify"]["stack_frame_bytes"]["peak"] = 0
    _refuse(lambda: q25bb.validate_bundle(report, wrong, controls, native_parity),
            "vos_copy_notify.stack_frame_bytes.peak disagrees")


def _trace_fingerprint() -> None:
    raw = b"I 3 0000000080000000 00000013\r\nT 0 28\nignored\nT 1 17\n"
    normalized = b"I 0000000080000000 00000013\nT 0 28\nT 1 17"
    ensure(q25bb._trace_details(raw) == (3, _sha256(normalized), [28, 17]),
           "normalized trace digest, record count and trap order agree")
    _refuse(lambda: q25bb._trace_details(b"SUCCESS\n"), "trace contains zero commit records")


def _qualified_compiler_provenance() -> None:
    report, envelope, controls = q25bb.validate_bundle_dir(BUNDLE_DIR)
    native_parity = json.loads(read_record(BUNDLE_DIR / "native-parity.json"))
    qualification_path = EVIDENCE_ROOT / "q39/validator-repair-qualification-20261203/report.json"
    qualification = json.loads(read_record(qualification_path))
    primary = qualification["compiler_provenance_read_verdict"]["qual-v2-1"]
    toolchain = next(
        entry["toolchain"] for entry in qualification["qualifications"]
        if entry["ccomp_sha256"] == primary["compiler_sha256"]
    )
    qualified = dict(report)
    del qualified["qualified_target_entry_producer_refusal"]
    qualified["compiler_sha256"] = primary["compiler_sha256"]
    qualified["compiler_provenance"] = {
        key: primary[key] for key in ("build_receipt", "compiler_sha256", "revision", "source_count")
    } | {"toolchain": toolchain}
    q25bb.validate_bundle(qualified, envelope, controls, native_parity)

    with tempfile.TemporaryDirectory(prefix="q25bb-lock-") as directory:
        root = Path(directory)
        archive, current = root / compiler_provenance.Q39_LOCK, root / compiler_provenance.LOCK
        archive.parent.mkdir(parents=True)
        current.parent.mkdir(parents=True)
        archive.write_bytes(compiler_provenance.q39_lock(REPO_ROOT).read_bytes())
        current.write_bytes(archive.read_bytes() + b"\n")
        q25bb.validate_bundle(qualified, envelope, controls, native_parity, root=root)
        _refuse(lambda: compiler_provenance.portable(qualified["compiler_provenance"], current),
                "does not bind the recorded lock")
        substituted = copy.deepcopy(qualified)
        substituted["compiler_provenance"]["toolchain"]["lock_sha256"] = hashlib.sha256(current.read_bytes()).hexdigest()
        _refuse(lambda: q25bb.validate_bundle(substituted, envelope, controls, native_parity, root=root),
                "does not bind the recorded lock")
        archive.write_bytes(current.read_bytes())
        _refuse(lambda: q25bb.validate_bundle(substituted, envelope, controls, native_parity, root=root),
                "retained Q39 compiler lock differs")

    for changes, diagnostic in (
        ({"compiler_provenance": None}, "requires complete contained compiler provenance"),
        ({"compiler_sha256": "0" * 64}, "compiler_sha256 mismatch"),
        ({"qualified_target_entry_producer_refusal": "refused"}, "qualified compiler includes a producer refusal"),
        ({"compiler_sha256": report["compiler_sha256"]}, "historical compiler includes qualified provenance"),
    ):
        _refuse(lambda changes=changes: q25bb.validate_bundle(
            qualified | changes, envelope, controls, native_parity,
        ), diagnostic)

    wrong_producer = copy.deepcopy(qualified)
    wrong_producer["compiler_provenance"]["compiler_sha256"] = report["compiler_sha256"]
    _refuse(lambda: q25bb.validate_bundle(wrong_producer, envelope, controls, native_parity),
            "compiler provenance digest mismatch")


def cases() -> list[Case]:
    return [
        Case("copy-q25bb-client-retained-bundle-passes", _retained_bundle_positive),
        Case("copy-q25bb-client-binds-native-report-schema", _native_report_schema),
        Case("copy-q25bb-client-stages-exact-pinned-inputs", _pinned_snapshot),
        Case("copy-q25bb-client-wrapper-and-scoping", _wrapper_and_client_scoping),
        Case("copy-q25bb-client-preserves-trace-fingerprint", _trace_fingerprint),
        Case("copy-q25bb-client-binds-qualified-compiler-provenance", _qualified_compiler_provenance),
        Case("copy-q25bb-client-refuses-mutated-reports", _mutated_report_refusals),
        Case("copy-q25bb-client-refuses-incomplete-resource-evidence", _resource_evidence_refusals),
    ]
