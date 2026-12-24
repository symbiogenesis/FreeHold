# SPDX-License-Identifier: Apache-2.0
"""Check [the shared replay inputs](../../docs/implementation/contracts/roster-measurement.md#shared-target-evidence)."""

import gzip
import json
from functools import partial
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import asm, copy_target, image, receipts, simulator_build, supervisor, supervisor_manifest
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

_ROOT = TOOLS.parent
_RECORDS = _ROOT / "docs/implementation/retained-evidence"
_MEASURE = _RECORDS / "m72-m73-copy-visits-20261224"
_INSTALL = _RECORDS / "m71a-copy-roster-entry-20261224"
_STORAGE = _RECORDS / "m53d-q44-typed-resident-exchange-20261224"


def _recovery() -> dict[str, Any]:
    blob = (_RECORDS / "m71b-interrupted-copy-20261224/report.json.gz").read_bytes()
    return json.loads(gzip.decompress(blob))


def _producers() -> None:
    receipt = gzip.decompress((_RECORDS / "m8a-shared-simulator-20261224/simulator-build.json.gz").read_bytes())
    build = json.loads(receipt)
    profile = receipts.digest(_ROOT / "model/config/verifiedos.json")
    model = build["identity"]["model_inputs"]
    binary = build["artifacts"][simulator_build.ARTIFACT]
    expected = (digest_bytes(receipt), binary, profile)
    ensure(build["passed"] and build["inputs_unchanged"] and build["full_model_acceptance"] == "pending"
           and build["identity"]["profile_sha256"] == model["model/config/verifiedos.json"] == profile,
           "focused build did not bind the profile")
    installed = json.loads(read_record(_INSTALL / "report.json"))
    measured = json.loads(read_record(_MEASURE / "report.json"))
    recovery = _recovery()
    erase = json.loads(read_record(_RECORDS / "m53d-typed-crypto-erase-20261224/erase.json"))
    protected = json.loads(read_record(_RECORDS / "m53d-protected-digest-20261224/report.json"))
    external = recovery["external"]
    ensure((measured["simulator_build_sha256"], measured["simulator_sha256"], measured["profile_sha256"])
           == (installed["simulator_build_sha256"], installed["simulator_sha256"], installed["configuration_sha256"])
           == (external["build_receipt"], external["simulator"], recovery["model_sources"]["model/config/verifiedos.json"])
           == (erase["build_sha256"], erase["simulator_sha256"], erase["profile_sha256"])
           == (protected["build_sha256"], protected["source_bound_simulator"],
               protected["inputs"]["model/config/verifiedos.json"]) == expected
           and erase["model_inputs"] == recovery["model_sources"] == model, "mixed simulator or model identities")
    ensure(all(not record["production_admission"] for record in (installed, measured, recovery))
           and not installed["authenticated_handoff"] and not measured["full_roster"],
           "independent captures cannot attest the final image")

    blob = read_record(_MEASURE / "lowering/handoff.json")
    handoff = json.loads(blob)
    sources = handoff["source_record"]["sources"]
    target = handoff["target_record"]
    ensure(digest_bytes(blob) == measured["handoff"]["sha256"]
           and target["source_record_sha256"] == measured["source_record_sha256"]
           and target["assembly_sha256"] == measured["assembly_sha256"]
           and handoff["compiler_qualification"] == measured["compiler_qualification"], "copy handoff mismatch")
    files = {path: sha for path, sha in sources.items() if path.startswith("components/copy-service/")}
    ensure(bool(files) and all(archive["sources"][path] == sha for archive in (recovery, installed)
                              for path, sha in files.items()), "production copy inputs differ across captures")

    # Storage's receipt exchange used a separate simulator. Only its compiler and native inputs join here.
    crypto = json.loads(read_record(_STORAGE / "crypto.json"))
    owner = json.loads(read_record(_STORAGE / "owner.json"))
    compiler = target["compiler_provenance"]
    ensure(external["compiler"] == compiler["compiler_sha256"] and recovery["compiler_provenance"] == compiler,
           "different compiler for scalar recovery and copy")
    # Each checkout supplies its own lock path. Compare receipt roles and exact bytes across checkouts.
    expected_receipts = recovery["compiler_receipts_sha256"]
    for row in (crypto, owner, protected):
        provenance, inputs = row["compiler"]
        ensure(provenance == compiler and sorted(inputs.values()) == sorted(expected_receipts.values())
               and all(inputs[path] == sha for path, sha in expected_receipts.items()
                       if not path.endswith("/contained-compiler.lock")), "different storage compiler inputs")
    ensure(all(crypto[key] == owner[key] for key in ("development_simulator_sha256", "exchange_sha256",
                                                    "native_binary_sha256")), "unrelated storage transcript")
    for name in ("crypto.json", "manifest.json"):
        source = _STORAGE / name
        ensure(protected["inputs"][source.relative_to(_ROOT).as_posix()] == digest_bytes(read_record(source)),
               "protected digest input differs from the authenticated exchange")


def _service(assembly: bytes, placement: dict[str, Any], elf: bytes, layout: dict[str, Any]) -> str:
    entry = placement["entry"]
    compiler = asm.Assembler(assembly.decode(), "copy-service", text_base=entry)
    (text, data), _, first = compiler.assemble()
    cursor = compiler.symbols
    calls = placement["observed"]["calls"]
    public = ("vos_copy_init_generation", "vos_copy_submit", "vos_copy_take")
    if (first != entry or data.data or [cursor[name] for name in public]
            != [layout[name][0] for name in ("initialize", "submit", "take")]):
        raise ValueError("measured and installed ABI entries differ")
    if (len(calls) != 3 or [call["sentry"]["cursor"] for call in calls] != [entry, cursor[public[1]], cursor[public[2]]]
            or any(call["sentry"]["base"] != entry or call["sentry"]["bytes"] != len(text.data) for call in calls)):
        raise ValueError("protected entries have different executable authority")
    # The member adds a leading sentry jump. The entire remaining physical load must match through the trap fill.
    service = [segment for segment in image.read_fixed_loads(elf).segments
               if segment.flags == image.PF_R | image.PF_X and entry < segment.address < entry + len(text.data)]
    if len(service) != 1 or text.data[service[0].address - entry:] != service[0].data:
        raise ValueError("measured ELF differs from protected service")
    return digest_bytes(bytes(text.data))


def _body() -> None:
    measured = json.loads(read_record(_MEASURE / "report.json"))
    member = json.loads(read_record(_INSTALL / "report.json"))
    assembly = read_record(_INSTALL / "copy-service.s.txt")
    ensure(digest_bytes(assembly) == member["assembly_sha256"], "entry artifact changed")
    for name in ("lower", "upper"):
        elf = gzip.decompress((_MEASURE / f"{name}.elf.gz").read_bytes())
        timed = measured["results"][name]
        placement = member["results"][name]
        layout = timed["layout"]
        ensure(digest_bytes(elf) == timed["elf_sha256"] and placement["htif_exit"] == timed["htif_exit"] == 0
               and _service(assembly, placement, elf, layout) == member["text_sha256"],
               "unrelated physical member or placement")
        wrong = {**layout, "submit": layout["take"]}
        _refused(partial(_service, assembly, placement, elf, wrong), "ABI entries")
        changed = assembly.replace(b"cmove c30, c2", b"cmove c30, c3", 1)
        _refused(partial(_service, changed, placement, elf, layout), "measured ELF")


def _manifest() -> None:
    recovery = _recovery()
    snapshot = supervisor.checked_manifest(_ROOT)
    policy = json.loads(snapshot["manifest.json"])["payload"]
    expected = digest_bytes(supervisor_manifest.manifest_bytes(policy))
    reservation = digest_bytes(supervisor_manifest.slot_bytes(policy))
    ensure(expected == recovery["expected_manifest_sha256"], "current policy differs from the execution")
    ensure([case["name"] for case in recovery["results"]] == ["none", "interrupted", "manifest-write"],
           "missing recovery case")
    for case in recovery["results"]:
        binding = case["manifest_binding"]
        load = binding["manifest_load"]
        ensure(case["ok"] and binding["image_sha256"] == case["image_sha256"]
               and not binding["authenticated_boot"] and binding["expected_manifest_sha256"] == expected
               and load["sha256"] == reservation and load["bytes"] == supervisor_manifest.SLOT
               and load["permissions"] == "r", "recovery used different policy bytes or access")
        if case["name"] == "interrupted":
            reset = case["observations"]["copy_reset"]
            ensure(reset["cleared_bytes"] == copy_target.RING_BYTES,
                   "restarted copy ring differs from the measured allocation")


def cases() -> list[Case]:
    return [Case("focused model and compiler identities across bounded target captures", _producers),
            Case("measured service bytes and addresses match both installed protected entries", _body),
            Case("restarted target and current composer use identical immutable policy bytes", _manifest)]
