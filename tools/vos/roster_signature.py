# SPDX-License-Identifier: Apache-2.0
"""Execute target signature verification for an exact [scalar capture](roster_target.py#run)."""

import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vos import (
    authenticated_kernel_boot as handoff,
)
from vos import (
    boot,
    boot_chain,
    boot_chain_target,
    boot_crypto,
    boot_crypto_target,
    boot_handoff,
    composer,
    composition_copy,
    composition_roster_image,
    copy_activation,
    copy_envelope,
    copy_service,
    fixed_composition,
    image,
    jsonc,
    receipts,
    roster_copy,
    roster_wiring,
    shared_simulator,
    simulator_build,
    supervisor_manifest,
    tal_copy_checker,
)
from vos.atomic import atomic_path
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes


def _check_payload(record: dict[str, Any], payload: bytes, layout: handoff._Payload) -> list[dict[str, int | str]]:
    """Reconcile the pinned observations with the actual signed sections and public entries."""
    inventory = [{"section": s.name, "base": s.addr, "bytes": len(s.data), "flags": s.p_flags,
                  "sha256": digest_bytes(s.data)} for s in layout.sections]
    if composer.canonical_bytes(inventory) != composer.canonical_bytes(record["payload"]):
        raise ValueError("payload section inventory differs")
    members = composition_roster_image.ROSTER_MEMBERS
    entries = {members[0]: handoff.ENTRY}
    homes = {s.name: s for s in layout.sections}
    roles = (".text.kernel", ".text.supervisor", ".storage.crypto", ".storage.client", ".text.copy-service")
    for name, expected in zip(members[1:], roles, strict=True):
        section, address = layout.symbols[f"{name}._start"]
        home = homes.get(expected)
        if (section != expected or home is None or not home.executable or address % 4
                or not home.addr <= address <= home.addr + len(home.data) - 4
                or (name != "crypto-core" and address != home.addr)):
            raise ValueError(f"invalid installed entry for {name}")
        entries[name] = address
    if (record["entries"] != entries or entries["kernel"] != layout.entry
            or record["tohost"] != layout.tohost or len(set(entries.values())) != len(entries)):
        raise ValueError("entry or HTIF binding differs")
    observed = record["observations"]
    events = observed["events"]
    if (boot.boot_order(events, {"members": [{"id": name} for name in members]})
            or len(events) != record["expected"]["events"] or events[-1:] != ["EXIT 0"]
            or digest_bytes("".join(f"{line}\n" for line in events).encode("ascii")) != record["expected"]["event_sha256"]
            or observed["comparison"]["compared_bytes"] != sum(len(s.data) for s in layout.sections)):
        raise ValueError("event or loaded-byte coverage differs")
    roster_wiring.stages(record, homes[".text.supervisor"])
    grants = roster_wiring.storage_sites(layout.sections, tohost=layout.tohost, binding=entries["crypto-core"])
    if "storage_grants" in record and composer.canonical_bytes(grants) != composer.canonical_bytes(record["storage_grants"]):
        raise ValueError("storage grant witnesses differ from installed code")
    # Decode the exact installed member including the leading jump and guards.
    start = entries["copy-service"]
    service = next((s for s in image.read_fixed_loads(payload).segments if s.address == start), None)
    if service is None:
        raise ValueError("copy-service entry must start a physical load")
    exports = {"_start": start, **{name: layout.symbols[f"copy-service.{name}"][1]
                                  for name in copy_envelope.PUBLIC_ENTRIES}}
    composition_copy._production_copy_symbols(payload, service, exports, closed=True)
    checked = tal_copy_checker.check_installed_bytes(service.data, start, exports)
    if composer.canonical_bytes(checked) != composer.canonical_bytes(record["installed_copy_structure"]):
        raise ValueError("installed copy-service structure differs")
    for index, (name, call) in enumerate(zip(copy_activation.CALLS, observed["copy"]["calls"], strict=True)):
        sentry = call["sentry"]
        if (call["entry"] != name or call["outcome"] != "return" or sentry["base"] != start
                or sentry["bytes"] != len(service.data) or sentry["permission_code"] != 10
                or sentry["cursor"] != (exports[name] if index else start)):
            raise ValueError("copy-service call differs from installed entry or bounds")
    return grants


def _bind(root: Path, report_raw: bytes, captured: bytes, profile: bytes,
          report_sha256: str) -> tuple[bytes, dict[str, Any]]:
    """The caller pins the report independently of its key, image and observations."""
    if digest_bytes(report_raw) != report_sha256:
        raise ValueError("unexpected roster capture identity")
    record = json.loads(report_raw, object_pairs_hook=unique_object)
    configuration = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(configuration, dict) or not isinstance(platform := configuration.get("platform"), dict):
        raise TypeError("missing model platform")
    platform["instructions_per_tick"] = 1
    if (composer.canonical_bytes(configuration) != profile
            or record["configuration_sha256"] != digest_bytes(profile)
            or record["expected"]["image_sha256"] != digest_bytes(captured)
            or record["installation"]["image_sha256"] != digest_bytes(captured)
            or record["observations"]["expected"] != record["expected"]
            or record["capture_replayed"] is not True or record["htif_exit"] != 0):
        raise ValueError("roster capture, profile or execution binding differs")
    payload = bytes(image.read_only_section(captured, ".boot_snapshot").data)
    layout = handoff._decode(payload)
    _check_payload(record, payload, layout)
    exports = {name.removeprefix("copy-service."): pc for name, (section, pc) in layout.symbols.items()
               if section == ".text.copy-service"}
    wiring = roster_copy.inspect(layout.sections, exports, layout.tohost, copy_service.configuration(root),
                                 record["observations"]["copy"])
    if "copy_wiring" in record and composer.canonical_bytes(record["copy_wiring"]) != composer.canonical_bytes(wiring):
        raise ValueError("copy wiring differs from installed instructions")
    policy, graph, tables = composition_roster_image.load_checked_tables(root)
    if (record["tables"] != tables or layout.manifest.name != supervisor_manifest.SECTION
            or layout.manifest.data != policy or image.read_only_section(payload, ".handler_graph").data != graph):
        raise ValueError("capture uses another graph or manifest")
    return _target(root, record, captured, payload, layout, profile, report_sha256)


def _target(root: Path, record: dict[str, Any], captured: bytes, payload: bytes,
            layout: handoff._Payload, profile: bytes, report_sha256: str) -> tuple[bytes, dict[str, Any]]:
    """Reconstruct both the traced and signature-verifying wrappers with one development signature."""
    signed = record["installation"]["authentication"]
    case = boot_crypto.Case("scalar", boot_chain.MLDSA, bytes.fromhex(signed["signer"]["root"]),
                            bytes.fromhex(signed["message"]), b"", bytes.fromhex(signed["signature"]), True)
    sizes = boot_handoff.header_constants(root, "firmware/include/vos_signature.h")
    if (len(case.pk) != sizes["VOS_MLDSA87_PUBLIC_BYTES"]
            or len(case.signature) != sizes["VOS_MLDSA87_SIGNATURE_BYTES"]
            or digest_bytes(payload) != record["installation"]["payload_sha256"]
            or handoff._wrap(payload, layout, case, None) != captured):
        raise ValueError("captured wrapper differs from the signed payload")
    _, streams = boot_crypto_target.staged(root)
    verifier = streams[boot_chain.MLDSA]
    target = handoff._wrap(payload, layout, case, verifier)
    return target, {
        "capture_report_sha256": report_sha256, "capture_image_sha256": digest_bytes(captured),
        "payload_sha256": digest_bytes(payload), "configuration_sha256": digest_bytes(profile),
        "target_verifier_sha256": digest_bytes(verifier.encode()), "target_image_sha256": digest_bytes(target),
        "public_key_sha256": digest_bytes(case.pk), "signature_sha256": digest_bytes(case.signature),
    }


def _execute(work: Path, simulator: Path, profile: bytes, target: bytes,
             test: tuple[str, int | None, int]) -> dict[str, object]:
    name, corrupt, expected = test
    blob = target if corrupt is None else handoff._flip_load(target, corrupt)
    config = work / f"{name}.json"
    path = work / f"{name}.elf"
    config.write_bytes(profile)
    path.write_bytes(blob)
    limit = 12_000_000_000
    result = subprocess.run([str(simulator), "--config", str(config), "--inst-limit", str(limit), str(path)],
                            cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800, check=False)
    verdict = boot_chain_target.classify(result.stdout.decode(), result.returncode, limit)
    if (verdict.code != expected or verdict.kind != ("failure" if expected else "success")
            or config.read_bytes() != profile or path.read_bytes() != blob):
        raise ValueError(f"{name}: changed inputs or unexpected exit: {verdict}")
    print(f"ok target signature {name} (HTIF {expected})", flush=True)
    return {"mode": name, "image_sha256": digest_bytes(blob), "process_exit": result.returncode,
            "htif_exit": verdict.code, "log_sha256": digest_bytes(result.stdout)}


def run(root: Path, lane: Path, build: Path, source: Path | None,
        capture: str, expected: str, output: str) -> dict[str, object]:
    """Reuse the signed payload and its two traced runs for a distinct untraced verification."""
    directory = fixed_composition.store_path(root, capture)
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("target signature check requires a fresh output directory")
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"

    def bind() -> tuple[bytes, dict[str, Any], bytes]:
        shared_simulator.read(root, simulator, receipt, source)
        profile = (directory / "profile.json").read_bytes()
        report = (directory / "report.json").read_bytes()
        target, identities = _bind(root, report, (directory / "roster.elf").read_bytes(), profile, expected)
        identities.update(simulator_sha256=receipts.digest(simulator), simulator_build_sha256=receipts.digest(receipt))
        record = json.loads(report, object_pairs_hook=unique_object)
        if any(record[key] != identities[key] for key in ("simulator_sha256", "simulator_build_sha256")):
            raise ValueError("target verifier requires the capture simulator and receipt")
        return target, identities, profile

    target, identities, profile = bind()
    tests = (("pass", None, 0), ("snapshot", handoff.SNAPSHOT, 91), ("signature", handoff.SIGNATURE, 90))
    with (tempfile.TemporaryDirectory(prefix="roster-signature-", dir=lane) as temporary,
          ThreadPoolExecutor(max_workers=min(len(tests), os.process_cpu_count() or 1)) as pool):
        runs = [pool.submit(_execute, Path(temporary), simulator, profile, target, test) for test in tests]
        results = [run.result() for run in runs]
    if bind() != (target, identities, profile):
        raise ValueError("signature inputs changed during target execution")
    report = {"schema_version": 1, "scope": "untraced development-key target signature",
              **identities, "cases": results, "production_admission": False, "full_roster": False,
              "rot_release": False, "reset_authority": True, "final_target_acceptance": False}
    destination.mkdir(parents=True)
    raw = composer.canonical_bytes(report)
    with atomic_path(destination / "target.json") as pending:
        pending.write_bytes(raw)
        if pending.read_bytes() != raw:
            raise ValueError("incomplete signature report")
    return report
