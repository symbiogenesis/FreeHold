# SPDX-License-Identifier: Apache-2.0
"""Host checks for the [offline interface export](../README.md#offline-holdfast-interface-export)."""

import gzip
import json
import tempfile
import tomllib
from collections.abc import Generator
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import (
    composition_packet,
    copy_service,
    device_registers,
    holdfast_copy,
    holdfast_handoff_census,
    holdfast_interface_review,
    holdfast_interfaces,
    receipts,
    ring,
)
from vos.jsonutil import unique_object
from vos.retained_evidence import EVIDENCE, read_record

_WORKSPACE = "out/inputs"
_RING = ring.DECLARATION
_REGISTERS = device_registers.DECLARATION
_PACKET = composition_packet.CALL_LAYOUT_REL
_RETURNED = ("out/interfaces.lock", "out/interfaces-report.json")
_BYTECODE = TOOLS.parent / EVIDENCE / "holdfast-interfaces-36bfa91-20261227"
_NATIVE = TOOLS.parent / EVIDENCE / "holdfast-interfaces-c010e0b-20261228"
_PREPARED = TOOLS.parent / EVIDENCE / "holdfast-interfaces-b8b4875-20261229"
_LINKED = TOOLS.parent / EVIDENCE / "holdfast-interfaces-64253b0-20261229"
_SCHEDULE = TOOLS.parent / EVIDENCE / "holdfast-interfaces-76297bf-20261230"
_VERDICT = TOOLS.parent / EVIDENCE / "holdfast-interfaces-5827a8a-20261231"
_STORAGE = TOOLS.parent / EVIDENCE / "holdfast-interfaces-d1c0dda-20261231"
_OWNER = TOOLS.parent / EVIDENCE / "holdfast-interfaces-a756d08-20261231"
_INSPECTION = TOOLS.parent / EVIDENCE / "holdfast-interfaces-4004a2d-20261231"
_LOAN_REPLAY = TOOLS.parent / EVIDENCE / "holdfast-interfaces-4396493-20270101"
_BUNDLED = TOOLS.parent / EVIDENCE / "holdfast-interfaces-fd5e173-20261229"


@contextmanager
def _fixture() -> Generator[Path]:
    with tempfile.TemporaryDirectory(prefix="holdfast-interfaces-test-") as scratch:
        root = Path(scratch).resolve()
        for rel in (_RING, _REGISTERS, _PACKET, *holdfast_interfaces._SUPPORT):
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((TOOLS.parent / rel).read_bytes())
        yield root


def _refuses(root: Path, message: str, *, check: bool = False, destination: str = _WORKSPACE,
             comparison: tuple[str, str] | None = None, copy_source: str | None = None,
             client: tuple[str, str] | None = None, client_build: str | None = None,
             client_bundle: str | None = None) -> None:
    try:
        holdfast_interfaces.run(root, destination, check=check, comparison=comparison, copy_source=copy_source,
                                client=client, client_build=client_build, client_bundle=client_bundle)
    except (ValueError, OSError) as exc:
        ensure(message in str(exc), f"unexpected refusal: {exc}")
    else:
        raise AssertionError(f"expected refusal containing {message!r}")


def _exact_workspace() -> None:
    with _fixture() as root:
        export = holdfast_interfaces.run(root, _WORKSPACE, check=False)
        replay = holdfast_interfaces.run(root, _WORKSPACE, check=True)
        repeat = holdfast_interfaces.run(root, "out/other", check=False)
        ensure(export["status"] == "exported" and replay["status"] == "checked", "wrong verdicts")
        package = root / _WORKSPACE / "freehold/v1"
        manifest = tomllib.loads((package / "holdfast-package.toml").read_text(encoding="utf-8"))
        expected = {"name": "freehold", "revision": "v1", "edition": "math-2", "target": "rocq-gallina",
                    "inputs": ["ring-reference.json", "device-registers.json", "holdfast-packet-call.json"],
                    "modules": {}, "dependencies": {}, "mappings": {
                        "FreeHold.Ring": {"input": "ring-reference.json", "decoder": "freehold-ring-v1"},
                        "FreeHold.Registers": {"input": "device-registers.json", "decoder": "freehold-registers-v1"},
                        "FreeHold.Packet": {"input": "holdfast-packet-call.json", "decoder": "freehold-packet-v1"},
                    }}
        ensure(manifest == expected, "unexpected package contract")
        for source in (_RING, _REGISTERS, _PACKET):
            path = package / Path(source).name
            ensure(path.read_bytes() == (root / source).read_bytes(), f"changed {source} bytes")
        inputs = {rel: receipts.digest(root / rel) for rel in (_RING, _REGISTERS, _PACKET, *holdfast_interfaces._SUPPORT)}
        files = {f"freehold/v1/{path.name}": receipts.digest(path) for path in package.iterdir()}
        for report in (export, replay, repeat):
            ensure(report["files_sha256"] == files and report["inputs_sha256"] == inputs, "identity drift")
        _refuses(root, "already exists")


def _refuse_drift() -> None:
    with _fixture() as root:
        holdfast_interfaces.run(root, _WORKSPACE, check=False)
        package = root / _WORKSPACE / "freehold/v1"
        packet = package / Path(_PACKET).name
        original = packet.read_bytes()
        packet.write_bytes(original.replace(b"read-only", b"read-none"))
        _refuses(root, "stale", check=True)
        packet.unlink()
        _refuses(root, "inventory", check=True)
        packet.hardlink_to(root / _PACKET)
        _refuses(root, "aliased", check=True)
        packet.unlink()
        packet.write_bytes(original)
        extra = package / "Injected.hf"
        extra.write_bytes(b"")
        _refuses(root, "inventory", check=True)
        extra.unlink()
        (root / _PACKET).write_bytes(original + b"\n")
        _refuses(root, "stale", check=True)
        ensure(packet.read_bytes() == original, "check repaired stale output")


def _refuse_invalid_inputs() -> None:
    with _fixture() as root:
        for rel, before, after, reason in (
            (_RING, b'"capacity": 64', b'"capacity": 63', "bounded C"),
            (_RING, b'"capacity": 64', b'"capacity": 64, "capacity": 64', "duplicate"),
            (_RING, b'"profile_version": 1', b'"profile_version": true', "schema or IDL profile"),
            (_RING, b'"profile_version": 1', b'"profile_version": 1, "extra": NaN', "non-integer"),
            (device_registers.PLATFORM, b" ", b"  ", "model bundle is stale"),
            (_RING, b'"read_extent"', b'"write_extent"', "unsupported ring_reference"),
            (_REGISTERS, b'"name": "status"', b'"name": "mutant"', "review complete field coverage"),
            (_PACKET, b'"read-only"', b'"read-write"', "protected ABI"),
            (_PACKET, b'"bytes": 40', b'"bytes": 32', "protected ABI"),
        ):
            source = root / rel
            raw = source.read_bytes()
            ensure(before in raw, f"mutation site missing in {rel}")
            source.write_bytes(raw.replace(before, after, 1))
            _refuses(root, reason)
            source.write_bytes(raw)
        source = root / _REGISTERS
        registers = json.loads(source.read_bytes(), object_pairs_hook=unique_object)
        block = registers["platform"]["blkdev"]["registers"]
        next(reg for reg in block if reg["name"] == "status")["access"] = "wo"
        registers["reviewed_layout_sha256"] = device_registers.coverage_fingerprint(
            registers["platform"], registers["harness"])
        source.write_bytes(json.dumps(registers).encode())
        _refuses(root, "access modes")
        source.unlink()
        _refuses(root, "missing")
        ensure(not (root / _WORKSPACE).exists(), "published invalid inputs")


def _decoder_limits() -> None:
    # An object, an array and 8,190 elements exactly consume the value budget.
    holdfast_interfaces._decode(b'{"items":[' + b'0,' * 8189 + b'0]}')
    holdfast_interfaces._decode(b'[' * 24 + b'"\\ud83d\\udd0d"' + b']' * 24)
    with _fixture() as root:
        source = root / _RING
        original = source.read_bytes()
        source.write_bytes(original.replace(b'"ring_dma"', b'"' + b'w' * 65 + b'"'))
        _refuses(root, "unsupported ring_reference")
        source.write_bytes(original.replace(b'"ring_dma"', b'"' + b'w' * 64 + b'"'))
        holdfast_interfaces.run(root, _WORKSPACE, check=False)
    with _fixture() as root:
        for rel in (_RING, _REGISTERS, _PACKET):
            source = root / rel
            original = source.read_bytes()
            source.write_bytes(original.ljust(65_537))
            _refuses(root, "exceeds 65536 bytes")
            source.write_bytes(original.ljust(65_536))
        holdfast_interfaces.run(root, _WORKSPACE, check=False)
        for rel, malformed, reason in (
            (_RING, b'[' * 25 + b'0' + b']' * 25, "24 container levels"),
            (_REGISTERS, b'{"items":[' + b'0,' * 8190 + b'0]}', "8192 JSON values"),
            (_PACKET, b'{"key":null,"key":true}', "duplicate"),
            (_PACKET, b'{"number":1.0}', "non-integer"),
            (_REGISTERS, b'{"number":1e2}', "non-integer"),
            (_RING, b'{"key":"\\ud800"}', "surrogates"),
            (_REGISTERS, b'{"\\udc00":false}', "surrogates"),
            (_PACKET, b'{"key":"\xff"}', "utf-8"),
        ):
            source = root / rel
            original = source.read_bytes()
            source.write_bytes(malformed)
            _refuses(root, reason, check=True)
            source.write_bytes(original)


def _refuse_path_or_input_race() -> None:
    with _fixture() as root:
        _refuses(root, "out/<workspace>", destination="interfaces/exports")
        _refuses(root, "traversing", destination="out/../escape")
        _refuses(root, "absolute", destination=root.as_posix())
        check = holdfast_interfaces._check_tree

        def change_input(workspace: Path, files: dict[str, bytes]) -> None:
            check(workspace, files)
            source = root / _RING
            source.write_bytes(source.read_bytes().replace(b"4096", b"4095", 1))

        with patch.object(holdfast_interfaces, "_check_tree", change_input):
            _refuses(root, "changed during validation")
        ensure(not any((root / "out").iterdir()), "partial workspace survived refusal")


def _retained_inputs(bundle: Path) -> tuple[dict[str, bytes], bytes, dict[str, Any], object]:
    files = {name: read_record(bundle / "freehold/v1" / name) for name in (
        "holdfast-package.toml", "ring-reference.json", "device-registers.json", "holdfast-packet-call.json",
    )}
    raw = read_record(bundle / "interfaces.lock")
    lock = json.loads(raw, object_pairs_hook=unique_object)
    report = holdfast_interfaces._decode(read_record(bundle / "interfaces-report.json"))
    return files, raw, lock, report


def _retained_comparison() -> None:
    """Use HoldFast's actual answer to the historical package, independent of live inputs."""
    files, raw, lock, report = _retained_inputs(TOOLS.parent / EVIDENCE / "holdfast-interfaces-e817759-20261220")
    result = holdfast_interface_review.compare(files, raw, lock, report)
    entry = lock["packages"]["freehold"]
    digests = {module: row["source_sha256"] for module, row in entry["mappings"].items()}
    ensure(result["status"] == "compared" and result["instance"] == entry["instance"]
           and result["mapped_sha256"] == digests, "historical HoldFast mappings disagree")


def _client_comparison() -> None:
    bundle = TOOLS.parent / EVIDENCE / "holdfast-interfaces-5a30781-20261221"
    inputs = _retained_inputs(bundle)
    raw = read_record(bundle / "review.lock")
    lock = json.loads(raw, object_pairs_hook=unique_object)
    report = json.loads(read_record(bundle / "review-assurance.json"), object_pairs_hook=unique_object)
    result = holdfast_interface_review.compare(*inputs, client=(raw, report))
    ensure(result["client"] == {"instance": lock["packages"]["review"]["instance"],
                                "reported_kernel_proofs": ["Boundaries", "Slot"], "claims": len(report["claims"])},
           "wrong client review")

    def refuses(client: dict[str, Any], answer: dict[str, Any], reason: str) -> None:
        # Recompute the enclosing digests so the inventory and policy checks decide.
        encode = holdfast_interface_review._encoded
        changed = encode(client) + b"\n"
        closure = {key: client[key] for key in ("root", "packages", "producer")}
        answer.update(lock_sha256=receipts.digest_bytes(changed), closure_sha256=receipts.digest_bytes(encode(closure)),
                      claims_sha256=receipts.digest_bytes(encode(answer["claims"])))
        try:
            holdfast_interface_review.compare(*inputs, client=(changed, answer))
        except ValueError as exc:
            ensure(reason in str(exc), f"wrong client refusal: {exc}")
        else:
            raise AssertionError(f"expected client refusal containing {reason!r}")

    stale = deepcopy(lock)
    stale["producer"]["frontend_sha256"] = "0" * 64
    refuses(stale, deepcopy(report), "client lock differs")
    changed = deepcopy(lock)
    changed["packages"]["freehold"]["mappings"]["FreeHold.Ring"]["origins"]["Capacity"] = [0, 2]
    refuses(changed, deepcopy(report), "client lock differs")
    for key, value in (("establishing_outcome", "baseline-safety"), ("assumptions", ["extra"]),
                       ("status", "conditional")):
        altered = deepcopy(report)
        next(row for row in altered["claims"] if row["declaration"] == "Slot")[key] = value
        refuses(lock, altered, "claim for Review.Interfaces.Slot")
    partial = deepcopy(report)
    partial["claims"] = [row for row in partial["claims"] if row["declaration"] != "Boundaries"]
    refuses(lock, partial, "missing client assurance claim")
    repeated = deepcopy(report)
    repeated["claims"][1] = repeated["claims"][0]
    refuses(lock, repeated, "duplicate or unexpected")
    unchecked = deepcopy(report)
    unchecked["coverage"]["kernel_checked"] = 1
    refuses(lock, unchecked, "mismatch: coverage")


def _client_foreign_authority() -> None:
    bundle = TOOLS.parent / EVIDENCE / "holdfast-interfaces-aa48543-20261224"
    inputs = _retained_inputs(bundle)
    raw = read_record(bundle / "review.lock")
    report = json.loads(read_record(bundle / "review-assurance.json"), object_pairs_hook=unique_object)

    def refuses(answer: dict[str, Any], section: str) -> None:
        try:
            holdfast_interface_review.compare(*inputs, client=(raw, answer))
        except ValueError as exc:
            ensure(f"mismatch: {section}" in str(exc), f"wrong client refusal: {exc}")
        else:
            raise AssertionError(f"expected a refusal for {section}")

    result = holdfast_interface_review.compare(*inputs, client=(raw, report))
    client = result["client"]
    ensure(isinstance(client, dict) and client.get("reported_kernel_proofs") == ["Boundaries", "Slot"],
           "wrong current client proofs")
    for section, field in (("policy", "foreign_grants"), ("coverage", "foreign_requirements")):
        changed = deepcopy(report)
        changed[section][field] = [{"kind": "external"}]
        refuses(changed, section)
        del changed[section][field]
        refuses(changed, section)
    stripped = deepcopy(report)
    del stripped["policy"]["foreign_grants"]
    del stripped["coverage"]["foreign_requirements"]
    refuses(stripped, "policy")


def _moved_registers() -> None:
    """A UART declaration moved the byte ranges of unchanged block-register definitions."""
    old = TOOLS.parent / EVIDENCE / "holdfast-interfaces-aa48543-20261224"
    new = _BYTECODE
    previous = _retained_inputs(old)
    current = _retained_inputs(new)

    def client(bundle: Path) -> tuple[bytes, object]:
        return read_record(bundle / "review.lock"), holdfast_interfaces._decode(read_record(bundle / "review-assurance.json"))

    compare = holdfast_interface_review.compare
    before = compare(*previous, client=client(old))
    after = compare(*current, client=client(new))
    ensure(before["mapped_sha256"] == after["mapped_sha256"] and before["instance"] != after["instance"],
           "the package instance must bind the changed register input even when mapped definitions agree")
    ensure(before["client"] != after["client"], "the importing client must bind the new dependency")
    for exports, receipts_from, review, reason in (
        (current, previous, old, "wrong lock origin for FreeHold.Registers"),
        (previous, current, new, "wrong lock origin for FreeHold.Registers"),
        (current, current, old, "client lock differs"),
    ):
        try:
            compare(exports[0], *receipts_from[1:], client=client(review))
        except ValueError as error:
            ensure(reason in str(error), f"wrong stale input refusal: {error}")
        else:
            raise AssertionError(f"expected stale input refusal: {reason}")


def _native_comparison() -> None:
    """Unchanged declarations still require new assurance bindings after a parser transition."""
    files, raw, lock, report = _retained_inputs(_NATIVE)
    previous = _retained_inputs(_BYTECODE)
    if not isinstance(report, dict):
        raise TypeError("missing native interface report")
    client = read_record(_NATIVE / "review.lock")
    claims = json.loads(read_record(_NATIVE / "review-assurance.json"), object_pairs_hook=unique_object)
    old_client = read_record(_BYTECODE / "review.lock")
    old_claims = json.loads(read_record(_BYTECODE / "review-assurance.json"), object_pairs_hook=unique_object)
    compare = holdfast_interface_review.compare
    current = compare(files, raw, lock, report, client=(client, claims))
    prior = compare(*previous, client=(old_client, old_claims))
    ensure(files == previous[0] and lock["packages"] == previous[2]["packages"]
           and current["client"] == prior["client"] and current["frontend_sha256"] != prior["frontend_sha256"]
           and "parser_runtime_sha256" in lock["producer"] and "ocamlrun_sha256" in previous[2]["producer"],
           "native parser transition changed package identities or reused the previous producer")

    def refuses(standalone: object, client_lock: bytes, answer: dict[str, Any], reason: str) -> None:
        answer["claims_sha256"] = receipts.digest_bytes(holdfast_interface_review._encoded(answer["claims"]))
        try:
            compare(files, raw, lock, standalone, client=(client_lock, answer))
        except ValueError as error:
            ensure(reason in str(error), f"wrong native comparison refusal: {error}")
        else:
            raise AssertionError(f"expected native comparison refusal: {reason}")

    refuses(previous[3], client, claims, "interface report mismatch: lock_sha256")
    refuses(report, old_client, old_claims, "client lock differs")
    refuses(report, client, old_claims, "client assurance report mismatch: lock_sha256")
    refuses(report, client, claims | {"claims": old_claims["claims"]}, "wrong mapped assurance binding")
    swapped = deepcopy(claims)
    a, b = (next(row for row in swapped["claims"] if row["declaration"] == name)
            for name in ("LimitReadExtent", "LimitWriteExtent"))
    a["binding_sha256"], b["binding_sha256"] = b["binding_sha256"], a["binding_sha256"]
    refuses(report, client, swapped, "wrong mapped assurance binding for FreeHold.Ring.Limit")
    for module in lock["packages"]["freehold"]["mappings"]:
        changed = deepcopy(report)
        unit = holdfast_interface_review._unit_name(lock["packages"]["freehold"], module)
        changed["units_sha256"][unit] = "1" * 64
        refuses(changed, client, claims, f"mapped Gallina differs from the declaration for {module}")


def _prepared_comparison() -> None:
    """Reconcile the prepared comparison with the fresh export and source check."""
    files, raw, lock, report = _retained_inputs(_PREPARED)
    if not isinstance(report, dict):
        raise TypeError("missing prepared interface report")
    review = read_record(_PREPARED / "review.lock")
    claims = read_record(_PREPARED / "review-assurance.json")
    decoded = json.loads(claims, object_pairs_hook=unique_object)
    compare = holdfast_interface_review.compare
    result = compare(files, raw, lock, report, client=(review, decoded))
    previous = _retained_inputs(_NATIVE)
    ensure(previous[0] == files and previous[2]["packages"] == lock["packages"]
           and previous[2]["producer"]["frontend_sha256"] != result["frontend_sha256"],
           "expected the same package under a new frontend")
    for filename, prefix in (("interface-compare.json", "out/"), ("copy-compare.json", "out/b8/")):
        receipt = json.loads(read_record(_PREPARED / filename), object_pairs_hook=unique_object)
        ensure(all(receipt[key] == value for key, value in result.items()), "different offline comparison")
        ensure(receipt["files_sha256"] == {"freehold/v1/" + name: receipts.digest_bytes(data)
                                          for name, data in files.items()}, "different package bytes")
        for name, data in (("interfaces.lock", raw), ("interfaces-report.json", read_record(_PREPARED / "interfaces-report.json")),
                           ("client.lock", review), ("client-report.json", claims)):
            ensure(receipt["inputs_sha256"][prefix + name] == receipts.digest_bytes(data), f"different input {name}")
        if filename == "copy-compare.json":
            links = {k: v["copy_span"] for k, v in report["utf8_byte_links"].items()}
            ensure(receipt["checked_copy_origins"] == links
                   and receipt["inputs_sha256"][prefix + "copy_service.hf"] == report["copy_source_sha256"],
                   "copy origins differ from prepared report")

    for stale in (read_record(_NATIVE / "review.lock"), raw):
        try:
            compare(files, raw, lock, report, client=(stale, decoded))
        except ValueError as error:
            ensure("client lock differs" in str(error), f"wrong stale client refusal: {error}")
        else:
            raise AssertionError("accepted a different client lock")


def _linked_comparison() -> None:
    """Join the Safe claims to the importing client's build and the standalone comparison."""
    files, raw, lock, report = _retained_inputs(_LINKED)
    if not isinstance(report, dict):
        raise TypeError("missing linked interface report")
    review = read_record(_LINKED / "review.lock")
    assurance = json.loads(read_record(_LINKED / "review-assurance.json"), object_pairs_hook=unique_object)
    build = json.loads(read_record(_LINKED / "review-build.json"), object_pairs_hook=unique_object)
    receipt = json.loads(read_record(_LINKED / "comparison.json"), object_pairs_hook=unique_object)
    compare = holdfast_interface_review.compare
    legacy = compare(files, raw, lock, report, client=(review, assurance))["client"]
    ensure(isinstance(legacy, dict) and "checked_client_gallina_sha256" not in legacy,
           "reported checked client bindings without a linked build")
    result = compare(files, raw, lock, report, client=(review, assurance), client_build=build)
    ensure(all(receipt[key] == value for key, value in result.items()), "different linked comparison")
    ensure(receipt["client"]["checked_client_gallina_sha256"] == build["modules"]["Review.Interfaces"]["gallina_sha256"],
           "wrong client unit")
    ensure(receipt["files_sha256"] == {"freehold/v1/" + name: receipts.digest_bytes(data)
                                      for name, data in files.items()}, "different linked package bytes")
    for name in ("interfaces.lock", "interfaces-report.json", "review.lock", "review-build.json", "review-assurance.json"):
        ensure(receipt["inputs_sha256"]["out/interface-review/" + name] == receipts.digest_bytes(read_record(_LINKED / name)),
               f"wrong linked input {name}")
    ensure(receipt["checked_copy_origins"] == {k: v["copy_span"] for k, v in report["utf8_byte_links"].items()}
           and receipt["inputs_sha256"]["out/interface-review/copy_service.hf"] == report["copy_source_sha256"],
           "linked copy source and interface origins differ")
    previous = _retained_inputs(_PREPARED)
    ensure(files == previous[0] and lock["packages"] == previous[2]["packages"]
           and result["frontend_sha256"] != previous[2]["producer"]["frontend_sha256"],
           "expected unchanged package bytes and a new frontend")

    def refuses(changed: object, reason: str, *, claims: dict[str, Any] = assurance) -> None:
        try:
            compare(files, raw, lock, report, client=(review, claims), client_build=changed)
        except ValueError as error:
            ensure(reason in str(error), f"unexpected linked comparison refusal: {error}")
        else:
            raise AssertionError(f"expected linked comparison refusal: {reason}")

    order = build["build_order"]
    for invalid in (order[::-1], order[:-1], [order[0], *order], [order[1], *order[1:]], [[], *order[1:]]):
        refuses(build | {"build_order": invalid}, "build order")
    refuses(build | {"lock_sha256": receipts.digest_bytes(read_record(_PREPARED / "review.lock"))}, "differs from the lock")
    refuses(build | {"modules": {}}, "client Gallina digest")
    for module in order:
        for key, value in (("dependencies", [module]), ("instance", "1" * 64), ("source_sha256", "2" * 64),
                           ("file", "../other.v"), ("gallina_sha256", "3" * 64)):
            changed = deepcopy(build)
            changed["modules"][module][key] = value
            own_unit = module == "Review.Interfaces" and key == "gallina_sha256"
            refuses(changed, "wrong client assurance binding" if own_unit else "differs from the lock")
    for left, right in (("Slot", "Boundaries"), ("ContainsPermission", "ReadsStatus")):
        changed = deepcopy(assurance)
        a, b = (next(row for row in changed["claims"] if row["declaration"] == name) for name in (left, right))
        a["binding_sha256"], b["binding_sha256"] = b["binding_sha256"], a["binding_sha256"]
        changed["claims_sha256"] = receipts.digest_bytes(holdfast_interface_review._encoded(changed["claims"]))
        refuses(build, "wrong client assurance binding for Review.Interfaces.", claims=changed)


def _bundled_comparison() -> None:
    """Reconstruct the linked imports without retaining the producer's Gallina."""
    _compare_bundle(_BUNDLED, _LINKED, "out/interface-review/")
    _compare_bundle(_SCHEDULE, _BUNDLED, "out/hf762-review/", holdfast_handoff_census.SCHEDULE_REVISION)
    _compare_bundle(_VERDICT, _SCHEDULE, "out/", holdfast_handoff_census.VERDICT_REVISION)
    _compare_bundle(_STORAGE, _VERDICT, "out/", holdfast_handoff_census.STORAGE_REVISION)
    _compare_bundle(_OWNER, _STORAGE, "out/", holdfast_handoff_census.OWNER_REVISION)
    _compare_bundle(_INSPECTION, _OWNER, "out/", holdfast_handoff_census.INSPECTION_REVISION)
    _compare_bundle(_LOAN_REPLAY, _INSPECTION, "out/", holdfast_handoff_census.BUNDLE_REVISION)


def _compare_bundle(directory: Path, prior: Path, prefix: str, revision: str | None = None) -> None:
    files, raw, lock, report = _retained_inputs(directory)
    if not isinstance(report, dict):
        raise TypeError("missing bundled interface report")
    review = read_record(directory / "review.lock")
    assurance = json.loads(read_record(directory / "review-assurance.json"), object_pairs_hook=unique_object)
    build = json.loads(read_record(directory / "review-build.json"), object_pairs_hook=unique_object)
    receipt = json.loads(read_record(directory / "comparison.json"), object_pairs_hook=unique_object)
    entry = lock["packages"]["freehold"]
    compare = holdfast_interface_review.compare
    result = compare(files, raw, lock, report, client=(review, assurance), client_build=build,
                     reviewed_revision=revision)
    if directory in {_SCHEDULE, _VERDICT}:
        # These receipts predate the explicit choice of a source inventory.
        ensure(result.pop("reviewed_revision") == revision, "wrong historical source inventory")
    observed = receipt["client"].pop("checked_bundle_sha256")
    ensure(all(receipt[key] == value for key, value in result.items()), "wrong bundled comparison")
    ensure(observed == {"HoldFastPreludeV1.v": report["units_sha256"]["HoldFastPreludeV1.v"],
                        **{row["file"]: row["gallina_sha256"] for row in build["modules"].values()}},
           "linked bundle file observations differ")
    ensure(receipt["files_sha256"] == {"freehold/v1/" + name: receipts.digest_bytes(data)
                                      for name, data in files.items()}, "different export")
    for name in ("interfaces.lock", "interfaces-report.json", "review.lock", "review-assurance.json", "review-build.json"):
        ensure(receipt["inputs_sha256"][prefix + name] == receipts.digest_bytes(read_record(directory / name)),
               f"wrong bundled input {name}")
    ensure(receipt["checked_copy_origins"] == {k: v["copy_span"] for k, v in report["utf8_byte_links"].items()}
           and receipt["inputs_sha256"][prefix + "copy_service.hf"] == report["copy_source_sha256"],
           "wrong bundled copy source")
    previous = _retained_inputs(prior)
    ensure(previous[0] == files and previous[2]["packages"] == lock["packages"]
           and previous[2]["producer"]["frontend_sha256"] != result["frontend_sha256"],
           "expected a new frontend and unchanged interface declarations")
    old_review = read_record(prior / "review.lock")
    old_build = json.loads(read_record(prior / "review-build.json"), object_pairs_hook=unique_object)
    for client, linked, bundle, reason in (
        (old_review, build, None, "client lock differs"),
        (review, old_build, None, "differs from the lock"),
        (review, build, {}, "bundle inventory"),
    ):
        try:
            compare(files, raw, lock, report, client=(client, assurance), client_build=linked, client_bundle=bundle)
        except ValueError as error:
            ensure(reason in str(error), f"wrong stale linked refusal: {error}")
        else:
            raise AssertionError(f"accepted an invalid linked input: {reason}")

    for module, row in entry["mappings"].items():
        _, _, values = holdfast_interface_review._projection(module, files[row["input"]])
        name = build["modules"][module]["file"]
        key = {"FreeHold.Ring": "SlotMask", "FreeHold.Packet": "PacketDescriptorWritable",
               "FreeHold.Registers": "StatusReadable"}[module]
        value = values[key]
        values[key] = not value if type(value) is bool else value + 1
        digest = receipts.digest_bytes(holdfast_interface_review._mapped_unit(entry, module, values))
        # A standalone review has no client binding that could catch this change.
        mutant = report | {"units_sha256": report["units_sha256"] | {name: digest}}
        try:
            compare(files, raw, lock, mutant)
        except ValueError as error:
            ensure(f"mapped Gallina differs from the declaration for {module}" in str(error), str(error))
        else:
            raise AssertionError(f"accepted a changed definition in {module}")


def _reviewed_sources() -> None:
    """The original locks and claims agree even for a different reviewed revision."""
    _check_reviewed_sources(_OWNER, holdfast_handoff_census.OWNER_REVISION,
                            _STORAGE, holdfast_handoff_census.STORAGE_REVISION)
    _check_reviewed_sources(_INSPECTION, holdfast_handoff_census.INSPECTION_REVISION,
                            _OWNER, holdfast_handoff_census.OWNER_REVISION)
    _check_reviewed_sources(_LOAN_REPLAY, holdfast_handoff_census.BUNDLE_REVISION,
                            _INSPECTION, holdfast_handoff_census.INSPECTION_REVISION)


def _check_reviewed_sources(directory: Path, revision: str, previous: Path, previous_revision: str) -> None:
    compare = holdfast_interface_review.compare
    files, raw, lock, report = _retained_inputs(directory)
    if not isinstance(report, dict):
        raise TypeError("missing reviewed interface report")
    review = read_record(directory / "review.lock")
    claims = json.loads(read_record(directory / "review-assurance.json"), object_pairs_hook=unique_object)
    other = "a" * 64

    def refuse(reason: str, *, answer: dict[str, Any] = report, producer: dict[str, Any] = lock["producer"],
               inventory: str = revision, client: tuple[bytes, object] | None = None) -> None:
        changed = lock | {"producer": producer}
        encoded = holdfast_interface_review._encoded(changed) + b"\n"
        answer = answer | {"lock_sha256": receipts.digest_bytes(encoded)}
        if client is None:
            # These standalone reports pass all consistency checks before the source join.
            compare(files, encoded, changed, answer)
        try:
            compare(files, encoded, changed, answer, reviewed_revision=inventory, client=client)
        except ValueError as error:
            ensure(reason in str(error), f"wrong reviewed source refusal: {error}")
        else:
            raise AssertionError(f"accepted a different {reason}")

    refuse("unknown reviewed", inventory=revision[:7])
    refuse("unknown reviewed", inventory="a" * 40)
    refuse("package frontend", inventory=previous_revision, client=(review, claims))
    refuse("copy source", answer=report | {"copy_source_sha256": other})
    refuse("copy laws", answer=report | {"units_sha256": report["units_sha256"] | {"copy_service_laws.v": other}})
    refuse("assurance engine", client=(review, claims | {"engine_sha256": other}))
    for name in report["reviewer_sha256"]:
        refuse("interface reviewers", answer=report | {"reviewer_sha256": report["reviewer_sha256"] | {name: other}})
    producer = lock["producer"]
    prior = _retained_inputs(previous)[2]["producer"]
    if directory == _INSPECTION:
        refuse("parser inputs", producer=producer | {"parser_inputs": prior["parser_inputs"]})
    else:
        ensure(prior["parser_inputs"] == producer["parser_inputs"], "expected unchanged parser inputs")
    refuse("package frontend", producer=producer | {"frontend_sha256": prior["frontend_sha256"]})
    for name in producer["parser_inputs"]:
        refuse("parser inputs", producer=producer | {"parser_inputs": producer["parser_inputs"] | {name: other}})
    if directory == _LOAN_REPLAY:
        bundle = TOOLS.parent / EVIDENCE / "holdfast-q25ba-4396493-20270101"
        handoff = read_record(bundle / "verifiedos-handoff.json.gz")
        closure = json.loads(gzip.decompress(handoff), object_pairs_hook=unique_object)["source_closure"]
        # Hold the parser and every other frontend input fixed. Both changed
        # locks agree with their rehashed standalone reports before review.
        key = "toolchain/loan_saturation.py"
        inputs = holdfast_copy.frontend_inputs(revision, closure)
        omitted = {name: value for name, value in inputs.items() if name != key}
        stale = inputs | {key: holdfast_handoff_census.INSPECTION_SOURCES["tools/" + key]}
        for changed in (omitted, stale):
            digest = receipts.digest_bytes(holdfast_interface_review._encoded(changed))
            refuse("package frontend", producer=producer | {"frontend_sha256": digest})
        for field in ("parser_sha256", "parser_runtime_sha256", "python_sha256"):
            refuse("package tools", producer=producer | {field: other})
        toolchain = producer["parser_toolchain"]
        for tool in toolchain["binary_sha256"]:
            changed_tools = toolchain | {"binary_sha256": toolchain["binary_sha256"] | {tool: other}}
            refuse("package tools", producer=producer | {"parser_toolchain": changed_tools})
        with patch.object(holdfast_interface_review.retained_evidence, "read_record", side_effect=(handoff, raw)):
            refuse("packet receipt digest")
    with patch.object(holdfast_interface_review.retained_evidence, "read_record", return_value=raw):
        refuse("inventory digest")


def _bundle_files() -> None:
    """Reconstruct every client assertion with stand-ins for the external prelude and arithmetic proofs."""
    files, _, lock, report = _retained_inputs(_VERDICT)
    if not isinstance(report, dict):
        raise TypeError("missing bundled interface report")
    build = json.loads(read_record(_VERDICT / "review-build.json"), object_pairs_hook=unique_object)
    client = json.loads(read_record(_VERDICT / "review.lock"), object_pairs_hook=unique_object)["packages"]["review"]
    entry = lock["packages"]["freehold"]
    units = report["units_sha256"]
    prelude = "HoldFastPreludeV1.v"
    contents = {prelude: "(* Stand-in for the shared prelude. *)\n"}
    units[prelude] = receipts.digest_bytes(contents[prelude].encode())
    for module in build["build_order"][:-1]:
        _, _, values = holdfast_interface_review._projection(module, files[entry["mappings"][module]["input"]])
        contents[build["modules"][module]["file"]] = holdfast_interface_review._mapped_unit(entry, module, values).decode()
    reviewer = build["modules"]["Review.Interfaces"]
    namespace = holdfast_interface_review._namespace(client, "Review.Interfaces")
    imports = {build["modules"][mod]["file"][:-2]: holdfast_interface_review._namespace(entry, mod)
               for mod in reviewer["dependencies"]}
    header = holdfast_interface_review._unit_header(namespace, reviewer["source_sha256"], imports)
    witness, definitions = holdfast_interface_review._client_terms(entry, client)
    ensure(receipts.digest_bytes(witness.encode()) == "082c5fd00358b80ea551ff54911841003c60793d805a919540cdd515a5b8d187"
           and receipts.digest_bytes(definitions.encode()) ==
           "125b3180d154d96a596a30d9b5d65f0b8d9fad0003249bca39d9a2152dd2c839",
           "client terms differ from the reviewed producer bytes")
    support, proof = "(* Arithmetic support *)\n", "(* Proof of both goals *)"
    text = header + support + witness + proof + definitions + f"\n\nEnd HoldFastPackage_{namespace}.\n"
    contents[reviewer["file"]] = text
    reviewer["gallina_sha256"] = receipts.digest_bytes(text.encode())
    order = list(contents)
    bundle = {"schema": 2, "file_order": order, "files": contents, "modules": build["modules"],
              "prelude_sha256": units[prelude], "lock_sha256": build["lock_sha256"]}
    read = holdfast_interface_review._client_bundle

    def refuse(changed: object, reason: str) -> None:
        try:
            read(changed, build, entry, client, units)
        except ValueError as error:
            ensure(reason in str(error), f"wrong bundle refusal: {error}")
        else:
            raise AssertionError(f"accepted invalid linked bundle: {reason}")

    for mutation in ({"schema": 1}, {"modules": {}}, {"file_order": [*order, prelude]}, {"file_order": order[::-1]},
                     {"files": dict(list(contents.items())[1:])}, {"files": contents | {"../other.v": ""}},
                     {"prelude_sha256": "0" * 64}, {"lock_sha256": "1" * 64}, {"extra": []}):
        refuse(bundle | mutation, "bundle inventory")
    for name in order:
        refuse(bundle | {"files": contents | {name: contents[name] + "\n"}}, f"bytes differ for {name}")

    def rebind(before: str, after: str, reason: str) -> None:
        # The build and bundle now agree on the changed bytes.
        altered = text.replace(before, after, 1)
        ensure(altered != text, f"missing mutation target {before}")
        contents[reviewer["file"]] = altered
        reviewer["gallina_sha256"] = receipts.digest_bytes(altered.encode())
        refuse(bundle, reason)

    with (patch.object(holdfast_interface_review, "_AFFINE_SUPPORT", receipts.digest_bytes(support.encode())),
          patch.object(holdfast_interface_review, "_SLOT_PROOF", receipts.digest_bytes(proof.encode()))):
        ensure(read(bundle, build, entry, client, units) == {
            name: receipts.digest_bytes(data.encode()) for name, data in contents.items()
        }, "wrong linked file digests")
        rebind("Import HoldFastUnit_", "Import OtherUnit_", "namespace or imports differ")
        rebind(support, "", "arithmetic support")
        rebind(proof, "", "slot proof")
        for before, after in (
            ("Nat.ltb", "Nat.leb"), ("Nat.div", "Nat.modulo"), ("Nat.modulo", "Nat.div"),
            ("_d0_Capacity", "_d1_IndexMask"), ("holdfast_and", "holdfast_or"),
            ("StatusReadable", "StatusWritable"), ("Nat.leb", "Nat.ltb"),
            ("DescriptorWritePermissionOffset", "DescriptorReadPermissionOffset"),
            ("DescriptorWritePermissionBytes", "DescriptorReadPermissionBytes"),
            ("(32 :", "(40 :"), ("PacketDescriptorWritable", "PacketDescriptorReadable"),
        ):
            rebind(before, after, "boundary assertions")
        for assertion in definitions.split("\n\n")[3:]:
            rebind(assertion, "", "boundary assertions")


def _linked_build_inputs() -> None:
    with _fixture() as root:
        _return_files(root)
        client = ("out/review.lock", "out/review-assurance.json")
        for name in client:
            (root / name).write_bytes(read_record(_LINKED / Path(name).name))
        build = "out/review-build.json"
        bundle = "out/review-bundle.json"
        _refuses(root, "requires the client", check=True, comparison=_RETURNED, client_build=build)
        _refuses(root, "outside", check=True, comparison=_RETURNED, client=client, client_build=_WORKSPACE + "/build")
        for data, reason in ((b"null", "build report object"), (b'{"modules":{},"modules":{}}', "duplicate"),
                             (b" " * 1_048_577, "exceeds")):
            (root / build).write_bytes(data)
            _refuses(root, reason, check=True, comparison=_RETURNED, client=client, client_build=build)
        _refuses(root, "requires the client build", check=True, comparison=_RETURNED, client=client, client_bundle=bundle)
        (root / build).write_bytes(read_record(_LINKED / "review-build.json"))
        _refuses(root, "outside", check=True, comparison=_RETURNED, client=client, client_build=build,
                 client_bundle=_WORKSPACE + "/bundle")
        for data, reason in ((b"null", "bundle object"), (b'{"files":{},"files":{}}', "duplicate"),
                             (b" " * 1_048_577, "exceeds")):
            (root / bundle).write_bytes(data)
            _refuses(root, reason, check=True, comparison=_RETURNED, client=client, client_build=build, client_bundle=bundle)


def _return_files(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Pair a real producer with synthetic interface receipts for offline refusal tests."""
    holdfast_interfaces.run(root, _WORKSPACE, check=False)
    files = {path.name: path.read_bytes() for path in (root / _WORKSPACE / "freehold/v1").iterdir()}
    entry, _, mapped = holdfast_interface_review._entry(files)
    mappings = entry["mappings"]
    sha = receipts.digest_bytes(b"test identity")
    producer = _retained_inputs(_BYTECODE)[2]["producer"]
    lock = {"schema": 1, "root": ["freehold", "v1"], "packages": {"freehold": entry}, "producer": producer}
    lock_file = root / _RETURNED[0]
    lock_file.write_bytes(holdfast_interface_review._encoded(lock) + b"\n")
    links = holdfast_interface_review._links(mappings["FreeHold.Ring"]["origins"])
    report = {
        "status": "kernel-checked", "scope": "development interface comparison", "assumptions": [],
        "claims": ["copy_bounds", "slot_modulo", "block_direction", "packet_extent"],
        "lock_sha256": receipts.digest(lock_file), "copy_source_sha256": sha,
        "inputs_sha256": {module: receipts.digest_bytes(files[row["input"]]) for module, row in mappings.items()},
        "units_sha256": dict.fromkeys(holdfast_interface_review._unit_names(entry), sha) | mapped,
        "reviewer_sha256": dict.fromkeys(("interface_review.py", "copy_live_id_binding.py", "verification_site.py"), sha),
        "utf8_byte_links": {name: {"ring_span": span, "copy_span": [2 * i, 2 * i + 1]}
                            for i, (name, span) in enumerate(links.items())},
    }
    (root / _RETURNED[1]).write_bytes(json.dumps(report).encode())
    return lock, report


def _parser_identities() -> None:
    with _fixture() as root:
        lock, report = _return_files(root)
        bytecode = lock["producer"]
        native = _retained_inputs(_NATIVE)[2]["producer"]
        chain = native["parser_toolchain"]
        binaries = chain["binary_sha256"]

        def publish(producer: dict[str, Any]) -> None:
            raw = holdfast_interface_review._encoded(lock | {"producer": producer}) + b"\n"
            (root / _RETURNED[0]).write_bytes(raw)
            report["lock_sha256"] = receipts.digest_bytes(raw)
            (root / _RETURNED[1]).write_bytes(json.dumps(report).encode())

        for producer in (bytecode, native):
            publish(producer)
            result = holdfast_interfaces.run(root, _WORKSPACE, check=True, comparison=_RETURNED)
            ensure(result["status"] == "compared", "valid parser identity refused")

        for producer in (
            native | {"ocamlrun_sha256": bytecode["ocamlrun_sha256"]},
            {k: v for k, v in native.items() if k != "parser_runtime_sha256"},
            native | {"parser_runtime_sha256": "bad"},
            native | {"parser_inputs": bytecode["parser_inputs"]},
            bytecode | {"parser_inputs": native["parser_inputs"]},
            native | {"parser_inputs": {"reader": "0" * 64}},
        ):
            publish(producer)
            _refuses(root, "producer identity", check=True, comparison=_RETURNED)

        for producer in (
            bytecode | {"ocamlrun_sha256": "0" * 64},
            native | {"parser_toolchain": bytecode["parser_toolchain"]},
            bytecode | {"parser_toolchain": chain},
            native | {"parser_toolchain": chain | {"bytecode_interpreter": "ocamlrun"}},
            native | {"parser_toolchain": chain | {"menhir_executable": "menhir"}},
            native | {"parser_toolchain": chain | {"menhir_revision": "0" * 64}},
            native | {"parser_toolchain": chain | {"menhir_archive_sha512": "f" * 64}},
            native | {"parser_toolchain": chain | {"ocamllex": chain["ocamlopt"]}},
            native | {"parser_toolchain": chain | {"ocamlopt": "other"}},
            native | {"parser_toolchain": chain | {"ocamlc": None, "ocamlopt": None}},
            native | {"parser_toolchain": chain | {"binary_sha256": binaries | {"ocamlrun": "0" * 64}}},
            native | {"parser_toolchain": chain | {"binary_sha256": binaries | {"ocamlopt": None}}},
        ):
            publish(producer)
            _refuses(root, "parser tool identities", check=True, comparison=_RETURNED)


def _compare_origins() -> None:
    with _fixture() as root:
        source = root / _RING
        raw = source.read_bytes().replace(b'{', '{"note":"µ 🧭 and 64",'.encode(), 1)
        raw = raw.replace(b'"capacity":', b'"cap\\u0061city":', 1)
        source.write_bytes(raw)
        lock, report = _return_files(root)
        result = holdfast_interfaces.run(root, _WORKSPACE, check=True, comparison=_RETURNED)
        entry = lock["packages"]["freehold"]
        ensure(result["status"] == "compared" and result["instance"] == entry["instance"], "wrong comparison")
        links = report["utf8_byte_links"]
        start = raw.index(b"64", raw.index(b'"cap\\u0061city":'))
        ensure(links["SlotIndex"]["ring_span"] == [start, start + 2], "wrong capacity origin in UTF-8")
        ops = raw[slice(*links["OPERATION_COUNT"]["ring_span"])]
        ensure(ops.startswith(b"[") and ops.endswith(b"]")
               and json.loads(ops, object_pairs_hook=unique_object)
               == json.loads(raw, object_pairs_hook=unique_object)["worlds"][0]["operations"], "wrong array origin")
        for module, key, redirect in (("Ring", "LimitReadExtent", "LimitWriteExtent"),
                                      ("Registers", "StatusReadable", "VersionReadable"),
                                      ("Packet", "PacketDescriptorBytes", "DestinationDescriptorBytes")):
            mutant = deepcopy(lock)
            changed = mutant["packages"]["freehold"]
            origins = changed["mappings"]["FreeHold." + module]["origins"]
            origins[key] = origins[redirect]
            # Rebind the instance, lock digest and unit names so the independent origin check must decide.
            del changed["instance"]
            changed["instance"] = receipts.digest_bytes(holdfast_interface_review._encoded(["freehold", changed, {}]))
            (root / _RETURNED[0]).write_bytes(holdfast_interface_review._encoded(mutant) + b"\n")
            report["lock_sha256"] = receipts.digest(root / _RETURNED[0])
            report["units_sha256"] = dict.fromkeys(holdfast_interface_review._unit_names(changed),
                                                  report["copy_source_sha256"])
            (root / _RETURNED[1]).write_bytes(json.dumps(report).encode())
            _refuses(root, f"FreeHold.{module}.{key}", check=True, comparison=_RETURNED)
        for key, value, reason in (("source_sha256", "0" * 64, "mapped definitions"),
                                   ("decoder", "scalar-json-v1", "canonical interface package")):
            mutant = deepcopy(lock)
            mutant["packages"]["freehold"]["mappings"]["FreeHold.Ring"][key] = value
            (root / _RETURNED[0]).write_bytes(holdfast_interface_review._encoded(mutant) + b"\n")
            _refuses(root, reason, check=True, comparison=_RETURNED)


def _copy_example(root: Path) -> tuple[bytes, dict[str, list[int]]]:
    """Generate an independent, compact fixture with a comment and noncanonical spacing."""
    config = copy_service.configuration(root)
    ops = ring.declaration(root)["worlds"][0]["operations"]
    names = ["LIMIT_" + op["name"].upper() for op in ops]
    limits = dict(zip(names, config.payloads, strict=True))
    counts = {"CAPACITY": config.capacity, "OPERATION_COUNT": len(ops),
              "INDEX_SPAN": config.span, "MAX_BATCH": config.batch}
    code = "// µ 🧭 index & 63u32\r\nmodule Examples.CopyService;\n".encode()
    origins: dict[str, list[int]] = {}
    for kind, fields in (("u32", counts), ("usize", {"MAX_PAYLOAD": config.maximum, **limits})):
        for name, value in fields.items():
            literal = f"{value}{kind}".encode()
            code += f"public const {kind} {name}=".encode()
            origins[name] = [len(code), len(code) + len(literal)]
            code += literal + b";\n"
    code += b"public u32 SlotIndex(u32 index) ~> none ensures result<CAPACITY {let raw="
    mask = f"index & {config.capacity - 1}u32".encode()
    origins["SlotIndex"] = [len(code), len(code) + len(mask)]
    code += mask + b"; if(raw<CAPACITY){return raw;} return 0u32;}\n"
    code += b"public definition usize SpecPayloadLimit(u32 op)=>"
    for i, name in enumerate(names):
        code += f"if(op=={i}u32) {name} else ".encode()
    code += (b"0usize;\npublic usize PayloadLimit(u32 op) ~> none ensures result<=MAX_PAYLOAD "
             b"ensures result==SpecPayloadLimit(op) {\n")
    for i, name in enumerate(names):
        code += f"if(op=={i}u32){{return {name};}}\n".encode()
    return code + b"return 0usize;}\n", origins


def _copy_comparison() -> None:
    with _fixture() as root:
        _, report = _return_files(root)
        location = "out/copy.hf"
        source = root / location
        path = root / _RETURNED[1]
        data, origins = _copy_example(root)
        for name, span in origins.items():
            report["utf8_byte_links"][name]["copy_span"] = span

        def publish(raw: bytes, answer: dict[str, Any] = report) -> None:
            source.write_bytes(raw)
            path.write_bytes(json.dumps(answer | {"copy_source_sha256": receipts.digest_bytes(raw)}).encode())

        def refuse(reason: str) -> None:
            _refuses(root, reason, check=True, comparison=_RETURNED, copy_source=location)

        publish(data)
        run = holdfast_interfaces.run
        checked = run(root, _WORKSPACE, check=True, comparison=_RETURNED, copy_source=location)
        ensure(checked["checked_copy_origins"] == origins and source.read_bytes() == data, "wrong source locations")
        ensure("checked_copy_origins" not in run(root, _WORKSPACE, check=True, comparison=_RETURNED),
               "reported a missing source as checked")
        source.write_bytes(data + b"\n")
        refuse("copy source digest")
        redirected = deepcopy(report)
        first, last = (redirected["utf8_byte_links"][name] for name in ("LIMIT_READ_EXTENT", "LIMIT_WRITE_EXTENT"))
        first["copy_span"], last["copy_span"] = last["copy_span"], first["copy_span"]
        publish(data, redirected)
        refuse("wrong copy origin for LIMIT_")
        commented = deepcopy(report)
        start = data.index(b"index & 63u32")
        commented["utf8_byte_links"]["SlotIndex"]["copy_span"] = [start, start + len(b"index & 63u32")]
        publish(data, commented)
        refuse("wrong copy origin for SlotIndex")

        for old, new, reason in (
            (b"CAPACITY=64u32", b"CAPACITY=32u32", "for CAPACITY"),
            (b"MAX_BATCH=8u32", b"MAX_BATCH=8u64", "for MAX_BATCH"),
            (b"raw=index & 63u32", b"raw=index & 31u32", "for SlotIndex"),
            (b"raw<CAPACITY", b"raw>CAPACITY", "for SlotIndex"),
            (b"0u32) LIMIT_READ_EXTENT", b"0u32) LIMIT_WRITE_EXTENT", "for SpecPayloadLimit"),
            (b"return LIMIT_READ_EXTENT", b"return LIMIT_WRITE_EXTENT", "for PayloadLimit"),
            (b"return 0usize", b"return MAX_PAYLOAD", "for PayloadLimit"),
            (b"public const u32 CAPACITY", b"//public const u32 CAPACITY", "for CAPACITY"),
        ):
            ensure(data.count(old) == 1, "copy example anchor changed")
            publish(data.replace(old, new))
            refuse(reason)
        publish(data + b"public const u32 CAPACITY=64u32;")
        refuse("duplicate copy declaration")
        publish(data + b"/* comment */")
        refuse("unsupported copy source syntax")
        publish(data)
        _refuses(root, "standalone", check=True, copy_source=location)
        _refuses(root, "outside", check=True, comparison=_RETURNED, copy_source=_WORKSPACE + "/copy.hf")
        _refuses(root, "traversing", check=True, comparison=_RETURNED, copy_source="out/../copy.hf")
        source.write_bytes(b"x" * 65_537)
        refuse("exceeds")
        publish(data)
        check = holdfast_interfaces._check_tree

        def change_source(workspace: Path, files: dict[str, bytes]) -> None:
            check(workspace, files)
            source.write_bytes(data.replace(b"MAX_BATCH=8u32", b"MAX_BATCH=7u32"))

        with patch.object(holdfast_interfaces, "_check_tree", change_source):
            refuse("changed during validation")
        publish(data)
        (root / "out/alias.hf").hardlink_to(source)
        refuse("aliased")


def _compare_report() -> None:
    with _fixture() as root:
        _, report = _return_files(root)
        path = root / _RETURNED[1]
        original = path.read_bytes()
        links = deepcopy(report["utf8_byte_links"])
        links["SlotIndex"]["ring_span"] = links["MAX_BATCH"]["ring_span"]
        duplicate = deepcopy(report["utf8_byte_links"])
        duplicate["SlotIndex"]["copy_span"] = duplicate["CAPACITY"]["copy_span"]
        overlap = deepcopy(report["utf8_byte_links"])
        overlap["SlotIndex"]["copy_span"] = [1, 3]
        for key, value, reason in (
            ("assumptions", ["unexpected"], "assumptions"),
            ("claims", report["claims"][1:], "claims"),
            ("inputs_sha256", {}, "inputs_sha256"),
            ("lock_sha256", "0" * 64, "lock_sha256"),
            ("units_sha256", {}, "review identities"),
            ("utf8_byte_links", links, "wrong ring origin"),
            ("utf8_byte_links", duplicate, "overlapping copy origins"),
            ("utf8_byte_links", overlap, "overlapping copy origins"),
        ):
            path.write_bytes(json.dumps(report | {key: value}).encode())
            _refuses(root, reason, check=True, comparison=_RETURNED)
        path.write_bytes(b'{"status":"stale",' + original[1:])
        _refuses(root, "duplicate", check=True, comparison=_RETURNED)
        path.write_bytes(b" " * (1_048_576 + 1))
        _refuses(root, "exceeds", check=True, comparison=_RETURNED)
        path.write_bytes(original)
        _refuses(root, "outside", check=True, comparison=(_RETURNED[0], _WORKSPACE + "/file"))
        _refuses(root, "traversing", check=True, comparison=(_RETURNED[0], "out/../file"))
        alias = root / "out/report-copy"
        alias.hardlink_to(path)
        _refuses(root, "aliased", check=True, comparison=_RETURNED)
        ensure(path.read_bytes() == original, "comparison rewrote the report")
    with _fixture() as root:
        _return_files(root)
        # Re-export a valid declaration whose definitions are unchanged. Old receipts must still fail.
        source = root / _RING
        source.write_bytes(source.read_bytes() + b"\n")
        holdfast_interfaces.run(root, "out/fresh", check=False)
        _refuses(root, "canonical interface package", destination="out/fresh", check=True, comparison=_RETURNED)


def cases() -> list[Case]:
    return [Case("exact-workspace", _exact_workspace),
            Case("refuse-drift", _refuse_drift),
            Case("decoder-limits", _decoder_limits),
            Case("retained-holdfast-comparison", _retained_comparison),
            Case("review-client-comparison", _client_comparison),
            Case("review-client-foreign-authority", _client_foreign_authority),
            Case("review-client-moved-register-origins", _moved_registers),
            Case("review-client-native-assurance-bindings", _native_comparison),
            Case("review-client-prepared-comparison", _prepared_comparison),
            Case("review-client-linked-build", _linked_comparison),
            Case("review-client-bundled-comparison", _bundled_comparison),
            Case("reviewed-interface-sources", _reviewed_sources),
            Case("review-client-bundle-files", _bundle_files),
            Case("review-client-linked-inputs", _linked_build_inputs),
            Case("copy-source-origins", _copy_comparison),
            Case("parser-identities", _parser_identities),
            Case("compare-origins", _compare_origins),
            Case("compare-report", _compare_report),
            Case("refuse-invalid-inputs", _refuse_invalid_inputs),
            Case("refuse-path-or-input-race", _refuse_path_or_input_race)]
