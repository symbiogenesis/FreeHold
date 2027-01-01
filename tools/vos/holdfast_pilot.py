# SPDX-License-Identifier: Apache-2.0
"""Join the HoldFast pilot review to its two source inventories and replay subjects."""

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

from vos import copy_q25bb_client, holdfast_copy
from vos import holdfast_native_ir as ir

if TYPE_CHECKING:
    from pathlib import Path

_FILES: Final = ("handoff/handoff.json", "packet-decision.json", "packet-ir.json",
                 "copy-ir.json", "copy-slots.json", "emitted_slots.v")
_CLIENTS: Final = {"packet-ir.json": "examples/first_slice.hf", "copy-ir.json": "examples/copy_service.hf"}
_FLAGS: Final = dict.fromkeys(("production_admission", "artifact_accepted", "full_machine_refinement_closed"), False)
_CLIGHT: Final = ("caller", "clight", "loop", "read", "representation")


def _digest(value: object) -> bool:
    return isinstance(value, str) and ir._SHA256.fullmatch(value) is not None


def receipt_model(root: Path, receipt: Mapping[str, Any]) -> Path:
    """Match HoldFast's absolute simulator profile to this lane or its parent checkout."""
    from vos.retained_evidence import _no_links

    execution = ir._obj(receipt.get("execution_inputs"), "pilot execution inputs")
    files = ir._obj(execution.get("files"), "pilot execution files")
    profile = ir._obj(files.get("profile"), "pilot simulator profile")
    relative = "model/config/verifiedos.json"
    root = root.resolve(strict=True)
    active = root / relative
    _no_links(active)
    digest = ir._sha(active.read_bytes())
    ir._equal(profile.get("sha256"), digest, "pilot simulator profile digest")
    candidates = [root]
    if root.parent.name == ".worktrees":
        candidates.append(root.parent.parent)
    for checkout in candidates:
        path = checkout / relative
        if str(path) == profile.get("path"):
            _no_links(path)
            ir._equal(ir._sha(path.read_bytes()), digest, "prepared simulator profile digest")
            return checkout / "model"
    raise ValueError("pilot simulator profile outside the lane and parent checkout")


def prepared_bundle(directory: Path, expected: str, *, base: str, target: str) -> dict[str, str]:
    """Bind the supplemental inventories and lock inputs to the packet pilot before replay."""
    from vos.retained_evidence import _no_links

    def read(name: str) -> bytes:
        path = directory / name
        _no_links(path)
        ir._require(path.is_file(), f"missing prepared bundle file: {name}")
        return path.read_bytes()

    raw = read("bundle.json")
    ir._equal(ir._sha(raw), expected, "prepared bundle digest")
    bundle = ir._json(raw, "prepared bundle")
    handoff = read("review/handoff/handoff.json")
    manifest = ir._json(handoff, "prepared handoff")
    ir._equal(manifest.get("git_revision"), target, "prepared handoff revision")
    closure = _inventory(manifest)
    inputs = holdfast_copy.frontend_inputs(target, closure)
    review = ir._json(read("review/review.json"), "prepared review")
    files = ir._obj(review.get("files_sha256"), "prepared review files")
    ir._equal(files.get("handoff/handoff.json"), ir._sha(handoff), "prepared handoff bytes")
    packet = ir._obj(manifest.get("packet_replay"), "prepared packet")
    receipt = packet.get("receipt_sha256")
    ir._require(_digest(receipt) and receipt == review.get("receipt_sha256"), "prepared packet receipt differs")
    common = {
        "schema": 1, "source_closure_sha256": ir._sha(ir._canonical(closure)), "receipt_sha256": receipt,
        "ccomp_sha256": copy_q25bb_client.Q39_COMPILER_SHA256, "production_admission": False,
        "full_machine_refinement_closed": False,
    }
    replays = ir._sha(read("replays.json"))
    groups = {
        "clight": {f"packet-{kind}.json" for kind in _CLIGHT},
        "native": {*_CLIENTS, "copy_service-frames.v", "first_slice-frames.v", "native-stage0-ir.json",
                   "native-opt.json", *(f"native-{kind}.json" for kind in ir._projections(target))},
    }
    selected = ir._obj(bundle.get("sections"), "prepared sections")
    ir._require(bool(selected) and selected.keys() <= groups.keys(), "invalid prepared report groups")
    sections = {}
    digests = {"replays": replays}
    for group in selected:
        members: dict[str, str] = {}
        for name in sorted(groups[group]):
            data = read(name)
            if group == "clight":
                kind = name.removeprefix("packet-").removesuffix(".json")
                scope = "holdfast-packet-clight-" + ("additions" if kind == "clight" else kind)
                report = ir._json(data, name)
                identity = {**common, "producer_revision": target, "scope": scope}
                ir._equal({key: report.get(key) for key in identity}, identity, f"prepared {name} identity")
            members[name] = ir._sha(data)
        if group == "native":
            for name in _CLIENTS:
                ir._equal(members[name], files.get(name), f"prepared {name} pilot export")
        inventory = target + "\n" + "".join(f"{digest}  {name}\n" for name, digest in members.items())
        digests[group] = ir._sha(inventory.encode("ascii"))
        sections[group] = {"files_sha256": members, "inventory_sha256": digests[group]}
    ir._equal(bundle, {
        **common, "scope": "holdfast-freehold-replay-bundle", "git_revision": target, "base_revision": base,
        "manifest_sha256": manifest["manifest_sha256"], "artifact_accepted": False,
        "prepared_replays_sha256": replays, "sections": sections,
        "package_frontend": {"inputs_sha256": inputs, "frontend_sha256": ir._sha(ir._canonical(inputs))},
        "deployed_claims": {name: dict.fromkeys(keys, False) for name, keys in ir._DEPLOYED_CLAIMS.items()},
    }, "prepared bundle index")
    return digests


def prepared_replays(pilot: Path, expected: str, *, base: str, target: str) -> tuple[str, str]:
    """Resolve both prepared reports from one reviewed index without following producer paths."""
    from vos.retained_evidence import _no_links

    _no_links(pilot)
    pilot = pilot.resolve(strict=True)
    ir._require(pilot.name == "review" and pilot.is_dir(), "expected the prepared review directory")

    def read(path: Path) -> bytes:
        ir._require(path.is_file() and not path.is_symlink(), f"missing or redirected prepared report: {path}")
        return path.read_bytes()

    raw = read(pilot.parent / "replays.json")
    ir._equal(ir._sha(raw), expected, "prepared replay index digest")
    index = ir._json(raw, "prepared replay index")
    review = read(pilot / "review.json")
    claims = {name: dict.fromkeys(keys, False) for name, keys in ir._DEPLOYED_CLAIMS.items()}
    header = ir._sha(read(pilot.parent / "packet-header.json"))
    history = ir._sha(read(pilot.parent / "protected-history.json"))
    shared = {"schema": 1, "git_revision": target, "base_revision": base, "deployed_claims": claims, **_FLAGS}
    ir._equal(index, {
        **shared, "scope": "holdfast-freehold-prepared-replays", "prepared_pilot": str(pilot),
        "review_sha256": ir._sha(review), "prepared_header_sha256": header, "prepared_history_sha256": history,
    }, "prepared replay index")
    document = ir._json(review, "prepared pilot review")
    ir._equal({key: document.get(key) for key in shared}, shared, "prepared review identity")
    return header, history


def prepared_clight(directory: Path, expected: str, revision: str) -> dict[str, bytes]:
    """Read a reviewed group of supplemental reports once for the ordinary Clight readers."""
    from vos.retained_evidence import _no_links

    _no_links(directory)
    reports = {}
    inventory = [revision + "\n"]
    for kind in _CLIGHT:
        path = directory / f"packet-{kind}.json"
        _no_links(path)
        ir._require(path.is_file(), f"missing prepared Clight report: {path.name}")
        raw = path.read_bytes()
        inventory.append(f"{ir._sha(raw)}  {path.name}\n")
        reports[f"check-packet-{kind}"] = raw
    ir._equal(ir._sha("".join(inventory).encode("ascii")), expected, "prepared Clight inventory digest")
    return reports


def _inventory(manifest: Mapping[str, Any]) -> dict[str, Any]:
    revision = manifest.get("git_revision")
    ir._require(isinstance(revision, str) and ir._REVISION.fullmatch(revision) is not None,
                "invalid pilot revision")
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    ir._equal(manifest.get("manifest_sha256"), ir._sha(ir._canonical(unsigned)), "pilot handoff digest")
    closure = ir._obj(manifest.get("source_closure"), "pilot source closure")
    ir._require(closure.keys() >= set(_CLIENTS.values())
                and all(name and _digest(sha) for name, sha in closure.items()), "invalid pilot source inventory")
    return closure


def _check_reports(manifest: dict[str, Any], decision: dict[str, Any], closure_sha: str) -> dict[str, Any]:
    ir._equal([manifest.get(key) for key in ("schema", "scope", "run_live_checks", "replay_rocq")],
              [1, "holdfast-freehold-handoff-v1", True, True], "pilot handoff scope")
    ir._require(all(manifest.get(key) is False for key in _FLAGS), "pilot handoff claims admission")
    producers = ir._obj(manifest.get("local_producers"), "pilot producers")
    ir._require(producers.keys() >= {"Q25ba", "Q25bb", "Q25dd"}, "missing pilot producer")
    for name, producer in producers.items():
        live = ir._obj(ir._obj(producer, name).get("live_check"), "pilot live check")
        ir._require(live.get("accepted") is (name != "Q25ba"), f"unexpected {name} pilot verdict")
    claims = ir._obj(manifest.get("deployed_claims"), "pilot deployed claims")
    normalized = {key: {k: v for k, v in ir._obj(entry, key).items() if k != "descriptions"}
                  for key, entry in claims.items()}
    ir._equal(normalized, {key: dict.fromkeys(names, False) for key, names in ir._DEPLOYED_CLAIMS.items()},
              "pilot deployed claims")
    protected = ir._obj(manifest.get("protected_entry"), "pilot protected entry")
    ir._require(set(protected) == {"report", "report_sha256"} and isinstance(protected["report"], str)
                and bool(protected["report"]) and _digest(protected["report_sha256"]), "invalid pilot protected entry")
    packet = ir._obj(manifest.get("packet_replay"), "pilot packet replay")
    receipt = packet.get("receipt_sha256")
    ir._require(_digest(receipt) and packet.get("proof_replayed") is False, "invalid pilot packet replay")
    expected = {
        "scope": "holdfast-packet-clight-decision", "schema": 1, "producer_revision": manifest["git_revision"],
        "receipt_sha256": receipt, "source_closure_sha256": closure_sha,
        "ccomp_sha256": copy_q25bb_client.Q39_COMPILER_SHA256, "proof_replayed": True, "compiler_replayed": True,
        "production_admission": False, "full_machine_refinement_closed": False,
    }
    ir._equal({k: decision.get(k) for k in expected}, expected, "pilot decision identity")
    return {"deployed_claims": normalized, "protected_entry": protected, "receipt_sha256": receipt}


def _check_files(directory: Path, files: dict[str, Any], closure: dict[str, Any], reports: dict[str, Any]) -> None:
    required = {**files, "handoff/packet/qualification.json": reports["receipt_sha256"],
                "handoff/protected/report.json": reports["protected_entry"]["report_sha256"]}
    native = {}
    for name, digest in required.items():
        path = directory / name
        ir._require(path.resolve().is_relative_to(directory.resolve()), f"pilot input escapes bundle: {name}")
        raw = path.read_bytes()
        ir._equal(ir._sha(raw), digest, f"pilot file {name}")
        if name in _CLIENTS or name == "copy-slots.json":
            native[name] = ir._json(raw, name)
    for name, source in _CLIENTS.items():
        client = native[name]
        erased = ir._obj(client.get("erased_ir"), f"{name} erased IR")
        for item in (client, erased):
            ir._equal([item.get(k) for k in ("schema", "scope", "source_path", "source_sha256")],
                      [2, "holdfast-native-stage0-ir-v2", source, closure[source]], f"pilot {name} source")
    slots = native["copy-slots.json"]
    expected = {
        "scope": "stage0-schema2-copy-slot-replay", "accepted": True, "production_admission": False,
        "axioms": [], "source_sha256": closure[_CLIENTS["copy-ir.json"]],
        "erased_ir_sha256": ir._sha(ir._canonical(native["copy-ir.json"]["erased_ir"])),
        "projection_sha256": files["emitted_slots.v"],
    }
    ir._equal({k: slots.get(k) for k in expected}, expected, "pilot slot proof")


def predecessor(evidence: Path, pin: Mapping[str, Any], comparison: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve the full handoff used for the producer's Git comparison, following at most one reuse."""
    from vos.holdfast_q35 import _Bundle

    prior = [item for item in pin["historical_replays"]
             if item["kind"] == "q25ba" and item["revision"] == comparison["previous_revision"]]
    ir._require(len(prior) == 1 and prior[0]["sha256"] == comparison["previous_manifest_sha256"],
                "pilot predecessor differs")
    entry = prior[0]
    bundle = _Bundle(evidence, entry["path"], entry["sha256"])
    record = bundle.document("comparison.json")
    ir._equal(record["producer_revision"], entry["revision"], "prior packet revision")
    if record.get("replay_mode") == "reused":
        entry = record["reused_from"]
        bundle = _Bundle(evidence, entry["path"], entry["sha256"])
    previous = bundle.document("verifiedos-handoff.json.gz")
    ir._equal(previous["git_revision"], entry["revision"], "prior pilot handoff")
    return previous


def verify(
    review: bytes, handoff: bytes, decision: bytes, previous: Mapping[str, Any], *, directory: Path | None = None,
) -> dict[str, Any]:
    """Verify the retained review index, optionally checking the original exported bytes."""
    index = ir._json(review, "pilot review")
    manifest = ir._json(handoff, "pilot handoff")
    prior, closure = _inventory(previous), _inventory(manifest)
    changed = {name: closure.get(name) for name in prior.keys() | closure.keys()
               if prior.get(name) != closure.get(name)}
    closure_sha = ir._sha(ir._canonical(closure))
    reports = _check_reports(manifest, ir._json(decision, "pilot decision"), closure_sha)
    files = ir._obj(index.get("files_sha256"), "pilot files")
    ir._require(set(files) == set(_FILES) and all(_digest(value) for value in files.values()),
                "invalid pilot file inventory")
    ir._equal([files["handoff/handoff.json"], files["packet-decision.json"]],
              [ir._sha(handoff), ir._sha(decision)], "pilot report bytes")
    ir._equal(index, {
        "schema": 1, "scope": "holdfast-freehold-pilot-review", "git_revision": manifest["git_revision"],
        "base_revision": previous["git_revision"], "changed_sources": changed, "source_closure_sha256": closure_sha,
        "manifest_sha256": manifest["manifest_sha256"], "files_sha256": files,
        "slot_projection_sha256": files["emitted_slots.v"], **reports, **_FLAGS,
    }, "pilot review index")
    if directory is not None:
        try:
            _check_files(directory, files, closure, reports)
        except OSError as error:
            raise ValueError(f"unreadable pilot evidence: {error}") from error
    return index
