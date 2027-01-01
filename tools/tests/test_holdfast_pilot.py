# SPDX-License-Identifier: Apache-2.0
"""Synthetic controls for the HoldFast development pilot review."""

import json
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import copy_q25bb_client, holdfast_copy, holdfast_pilot
from vos import holdfast_native_ir as ir

INDEPENDENT_CASES = True
type Row = dict[str, Any]


def _signed(data: Row) -> Row:
    return data | {"manifest_sha256": ir._sha(ir._canonical(data))}


def _fixture() -> tuple[Row, dict[str, bytes], Row]:
    packet, service = "examples/first_slice.hf", "examples/copy_service.hf"
    old = {packet: "0" * 64, service: "1" * 64, "old": "2" * 64}
    closure = {packet: "3" * 64, service: "1" * 64, "new": "2" * 64}
    previous = _signed({"git_revision": "a" * 40, "source_closure": old})
    claims = {name: dict.fromkeys(keys, False) for name, keys in ir._DEPLOYED_CLAIMS.items()}
    protected = {"report": "/test/report.json", "report_sha256": ir._sha(b"protected")}
    receipt = ir._sha(b"packet")
    manifest = _signed({
        "schema": 1, "scope": "holdfast-freehold-handoff-v1", "git_revision": "b" * 40,
        "source_closure": closure, "replay_rocq": True, "run_live_checks": True,
        "local_producers": {key: {"live_check": {"accepted": key != "Q25ba"}} for key in ("Q25ba", "Q25bb", "Q25dd")},
        "protected_entry": protected, "packet_replay": {"receipt_sha256": receipt, "proof_replayed": False},
        "deployed_claims": {key: value | {"descriptions": {}} for key, value in claims.items()},
        "production_admission": False, "artifact_accepted": False, "full_machine_refinement_closed": False,
    })
    decision = {
        "schema": 1, "scope": "holdfast-packet-clight-decision", "producer_revision": manifest["git_revision"],
        "source_closure_sha256": ir._sha(ir._canonical(closure)), "receipt_sha256": receipt,
        "ccomp_sha256": copy_q25bb_client.Q39_COMPILER_SHA256, "compiler_replayed": True, "proof_replayed": True,
        "production_admission": False, "full_machine_refinement_closed": False,
    }

    def client(source: str) -> Row:
        return {"schema": 2, "scope": "holdfast-native-stage0-ir-v2", "source_path": source,
                "source_sha256": closure[source]}

    files = {
        "handoff/handoff.json": ir._canonical(manifest), "packet-decision.json": ir._canonical(decision),
        "copy-ir.json": ir._canonical(client(service) | {"erased_ir": client(service)}),
        "packet-ir.json": ir._canonical(client(packet) | {"erased_ir": client(packet)}),
        "emitted_slots.v": b"projection",
        "copy-slots.json": ir._canonical({
            "scope": "stage0-schema2-copy-slot-replay", "source_sha256": closure[service],
            "erased_ir_sha256": ir._sha(ir._canonical(client(service))), "projection_sha256": ir._sha(b"projection"),
            "accepted": True, "axioms": [], "production_admission": False,
        }),
    }
    index = {
        "schema": 1, "scope": "holdfast-freehold-pilot-review", "git_revision": manifest["git_revision"],
        "base_revision": previous["git_revision"], "source_closure_sha256": decision["source_closure_sha256"],
        "changed_sources": {"old": None, "new": closure["new"], packet: closure[packet]},
        "receipt_sha256": receipt, "manifest_sha256": manifest["manifest_sha256"], "protected_entry": protected,
        "files_sha256": {name: ir._sha(data) for name, data in files.items()},
        "slot_projection_sha256": ir._sha(b"projection"), "deployed_claims": claims, "artifact_accepted": False,
        "production_admission": False, "full_machine_refinement_closed": False,
    }
    return index, files, previous


def _verify(index: Row, files: dict[str, bytes], previous: Row, directory: Path | None = None, *, reject: bool) -> None:
    try:
        result = holdfast_pilot.verify(ir._canonical(index), files["handoff/handoff.json"],
                                       files["packet-decision.json"], previous, directory=directory)
    except ValueError:
        if not reject:
            raise
    else:
        ensure(not reject and result == index, "incorrect pilot review verdict")


def _offline() -> None:
    index, files, previous = _fixture()
    _verify(index, files, previous, reject=False)
    for key, value in (
        ("schema", True), ("extra", True), ("base_revision", "a" * 39), ("git_revision", "a" * 40),
        ("changed_sources", {"old": None}), ("changed_sources", index["changed_sources"] | {"old": "2" * 64}),
        ("production_admission", 0), ("deployed_claims", {}), ("slot_projection_sha256", "2" * 64),
        ("files_sha256", index["files_sha256"] | {"extra": "0" * 64}),
        ("files_sha256", index["files_sha256"] | {"packet-ir.json": "bad"}),
    ):
        _verify(index | {key: value}, files, previous, reject=True)
    for name, key, value in (
        ("handoff/handoff.json", "run_live_checks", False),
        ("packet-decision.json", "proof_replayed", 1),
        ("packet-decision.json", "receipt_sha256", "7" * 64),
    ):
        altered = ir._canonical(json.loads(files[name]) | {key: value})
        with patch.dict(index["files_sha256"], {name: ir._sha(altered)}):
            _verify(index, files | {name: altered}, previous, reject=True)


def _portable() -> None:
    index, files, previous = _fixture()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for name, data in (files | {"handoff/packet/qualification.json": b"packet",
                                   "handoff/protected/report.json": b"protected"}).items():
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(data)
        _verify(index, files, previous, directory, reject=False)
        for name, key, value in (
            ("copy-slots.json", "axioms", ["unproved"]), ("copy-slots.json", "accepted", 1),
            ("copy-slots.json", "erased_ir_sha256", "3" * 64), ("copy-slots.json", "projection_sha256", "4" * 64),
            ("packet-ir.json", "source_sha256", "5" * 64), ("copy-ir.json", "schema", 1),
        ):
            altered = ir._canonical(json.loads(files[name]) | {key: value})
            (directory / name).write_bytes(altered)
            with patch.dict(index["files_sha256"], {name: ir._sha(altered)}):
                _verify(index, files, previous, directory, reject=True)
            (directory / name).write_bytes(files[name])
        (directory / "emitted_slots.v").write_bytes(b"changed")
        _verify(index, files, previous, directory, reject=True)


def _profile() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        main = Path(tmp).resolve()
        lane = main / ".worktrees" / "integration"
        relative = "model/config/verifiedos.json"
        profile: Row = {"sha256": ir._sha(b"reviewed")}
        receipt = {"execution_inputs": {"files": {"profile": profile}}}

        def check(path: Path, *, reject: bool = False) -> None:
            profile["path"] = str(path)
            try:
                model = holdfast_pilot.receipt_model(lane, receipt)
            except ValueError:
                ensure(reject, "matching recorded profile rejected")
            else:
                ensure(not reject and model == path.parent.parent, "wrong pilot simulator profile")

        for checkout in (lane, main, main / ".worktrees" / "other"):
            path = checkout / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(b"reviewed")
            check(path, reject=checkout not in (lane, main))
        (main / relative).write_bytes(b"changed")
        check(main / relative, reject=True)
        profile["sha256"] = ir._sha(b"changed")
        check(main / relative, reject=True)
        check(lane / relative, reject=True)


def _prepared() -> None:
    review, _, previous = _fixture()
    base, target = previous["git_revision"], review["git_revision"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        pilot = root / "review"
        pilot.mkdir()
        subjects = {pilot / "review.json": ir._canonical(review), root / "packet-header.json": b"instance",
                    root / "protected-history.json": b"history"}
        for path, raw in subjects.items():
            path.write_bytes(raw)
        index = {
            "schema": 1, "scope": "holdfast-freehold-prepared-replays", "base_revision": base, "git_revision": target,
            "prepared_pilot": str(pilot), "review_sha256": ir._sha(ir._canonical(review)),
            "prepared_header_sha256": ir._sha(b"instance"), "prepared_history_sha256": ir._sha(b"history"),
            "production_admission": False, "artifact_accepted": False, "full_machine_refinement_closed": False,
            "deployed_claims": review["deployed_claims"],
        }

        def check(data: Row, *, accept: bool = False, digest: str | None = None) -> None:
            raw = ir._canonical(data)
            (root / "replays.json").write_bytes(raw)
            try:
                bound = holdfast_pilot.prepared_replays(pilot, digest or ir._sha(raw), base=base, target=target)
            except ValueError:
                if accept:
                    raise
            else:
                ensure(accept and bound == (ir._sha(b"instance"), ir._sha(b"history")), "wrong prepared replay verdict")

        check(index, accept=True)
        check(index, digest="a" * 64)
        for field, value in (
            ("schema", True), ("git_revision", base), ("base_revision", target), ("prepared_pilot", str(root)),
            ("deployed_claims", {}), ("production_admission", 0), ("artifact_accepted", True),
            ("prepared_header_sha256", ir._sha(b"history")), ("other", False),
        ):
            check(index | {field: value})
        for path, raw in subjects.items():
            path.write_bytes(raw + b" ")
            check(index)
            path.write_bytes(raw)
        other = ir._canonical(review | {"git_revision": base})
        (pilot / "review.json").write_bytes(other)
        check(index | {"review_sha256": ir._sha(other)})


def _combined_bundle() -> None:
    review, files, previous = _fixture()
    base, target = previous["git_revision"], review["git_revision"]
    manifest = json.loads(files["handoff/handoff.json"])
    closure: dict[str, str] = defaultdict(lambda: "d" * 64, manifest["source_closure"])
    inputs = holdfast_copy.frontend_inputs(target, closure)
    del manifest["manifest_sha256"]
    manifest = _signed(manifest | {"source_closure": closure})
    files["handoff/handoff.json"] = ir._canonical(manifest)
    review["files_sha256"]["handoff/handoff.json"] = ir._sha(files["handoff/handoff.json"])
    review["manifest_sha256"] = manifest["manifest_sha256"]
    review["source_closure_sha256"] = ir._sha(ir._canonical(closure))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "review/handoff").mkdir(parents=True)
        (root / "review/handoff/handoff.json").write_bytes(files["handoff/handoff.json"])
        (root / "review/review.json").write_bytes(ir._canonical(review))
        (root / "replays.json").write_bytes(b"index")
        groups: Row = {}
        for group, names in (
            ("clight", ("packet-caller.json", "packet-clight.json", "packet-loop.json", "packet-read.json",
                        "packet-representation.json")),
            ("native", ("copy-ir.json", "copy_service-frames.v", "first_slice-frames.v", "native-opt.json",
                        "native-packet.json", "native-payload.json", "native-service.json", "native-stage0-ir.json",
                        "packet-ir.json")),
        ):
            inventory = target + "\n"
            members = {}
            for name in names:
                data = files.get(name, name.encode())
                if group == "clight":
                    kind = name[7:-5]
                    data = ir._canonical({
                        **json.loads(files["packet-decision.json"]), "source_closure_sha256": review["source_closure_sha256"],
                        "scope": "holdfast-packet-clight-" + ("additions" if kind == "clight" else kind),
                    })
                (root / name).write_bytes(data)
                members[name] = ir._sha(data)
                inventory += f"{members[name]}  {name}\n"
            groups[group] = {"files_sha256": members, "inventory_sha256": ir._sha(inventory.encode())}
        bundle: Row = {
            **{name: review[name] for name in ("schema", "git_revision", "base_revision", "source_closure_sha256",
                                               "manifest_sha256", "receipt_sha256", "deployed_claims")},
            "scope": "holdfast-freehold-replay-bundle", "sections": groups,
            "production_admission": False, "artifact_accepted": False, "full_machine_refinement_closed": False,
            "ccomp_sha256": copy_q25bb_client.Q39_COMPILER_SHA256, "prepared_replays_sha256": ir._sha(b"index"),
            "package_frontend": {"inputs_sha256": inputs, "frontend_sha256": ir._sha(ir._canonical(inputs))},
        }

        def check(index: Row, *, accept: bool = False) -> None:
            raw = ir._canonical(index)
            (root / "bundle.json").write_bytes(raw)
            try:
                bound = holdfast_pilot.prepared_bundle(root, ir._sha(raw), base=base, target=target)
            except ValueError:
                if accept:
                    raise
            else:
                ensure(accept and bound == {"replays": ir._sha(b"index"),
                       **{key: group["inventory_sha256"] for key, group in index["sections"].items()}},
                       "incorrect combined pilot verdict")

        check(bundle, accept=True)
        for group in groups:
            check(bundle | {"sections": {group: groups[group]}}, accept=True)
        for key in ("ccomp_sha256", "source_closure_sha256", "receipt_sha256", "manifest_sha256",
                    "prepared_replays_sha256", "git_revision", "base_revision"):
            check(bundle | {key: "0" * len(bundle[key])})
        for key, value in (("production_admission", 0), ("artifact_accepted", True), ("deployed_claims", {}),
                           ("sections", {}), ("sections", groups | {"other": {}})):
            check(bundle | {key: value})
        for key in ("toolchain/loan_saturation.py", "toolchain/../rocq/paired_sort.v"):
            stale = inputs.copy()
            del stale[key]
            check(bundle | {"package_frontend": {"inputs_sha256": stale, "frontend_sha256": ir._sha(ir._canonical(stale))}})
        for group in groups.values():
            for name in group["files_sha256"]:
                path = root / name
                raw = path.read_bytes()
                path.write_bytes(b"swapped")
                check(bundle)
                path.write_bytes(raw)
        for name, other in (("packet-read.json", "packet-loop.json"), ("packet-ir.json", "copy-ir.json")):
            path = root / name
            original = path.read_bytes()
            path.write_bytes((root / other).read_bytes())
            group = "native" if name == "packet-ir.json" else "clight"
            members = groups[group]["files_sha256"] | {name: ir._sha(path.read_bytes())}
            inventory = target + "\n" + "".join(f"{members[key]}  {key}\n" for key in sorted(members))
            changed = {"files_sha256": members, "inventory_sha256": ir._sha(inventory.encode())}
            check(bundle | {"sections": groups | {group: changed}})
            path.write_bytes(original)


def _clight_reports() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        revision = "7" * 40
        kinds = ("caller", "clight", "loop", "read", "representation")
        reports = {f"check-packet-{kind}": kind.encode() for kind in kinds}
        inventory = revision + "\n"
        for kind in kinds:
            path = root / f"packet-{kind}.json"
            path.write_bytes(kind.encode())
            inventory += f"{ir._sha(kind.encode())}  {path.name}\n"
        digest = ir._sha(inventory.encode())
        read = holdfast_pilot.prepared_clight
        ensure(read(root, digest, revision) == reports, "prepared Clight inputs changed")

        def reject(target: str) -> None:
            try:
                read(root, digest, target)
            except ValueError:
                return
            raise AssertionError("accepted a mismatched supplemental Clight report or revision")

        reject("1" * 40)
        for kind in kinds:
            path = root / f"packet-{kind}.json"
            path.write_bytes(b"altered")
            reject(revision)
            path.unlink()
            reject(revision)
            path.write_bytes(kind.encode())


def cases() -> list[Case]:
    return [
        Case("holdfast-pilot-offline-index", _offline),
        Case("holdfast-pilot-portable-inputs", _portable),
        Case("holdfast-pilot-prepared-replays", _prepared),
        Case("holdfast-pilot-prepared-clight", _clight_reports),
        Case("holdfast-pilot-combined-bundle", _combined_bundle),
        Case("holdfast-pilot-simulator-profile", _profile),
    ]
