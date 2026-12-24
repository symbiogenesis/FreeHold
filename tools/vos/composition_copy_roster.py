# SPDX-License-Identifier: Apache-2.0
"""Match [installed copy bytes](../composer/README.md#copy-service-roster-entry) to the observed entry transfer."""

from pathlib import Path
from typing import Any, Final

from vos import (
    boot,
    composer,
    composition,
    composition_copy,
    composition_copy_handoff,
    composition_copy_install,
    composition_copy_member,
    composition_copy_probe,
    copy_activation,
    copy_service,
    copy_switch_trace,
    image,
    trace,
)
from vos.receipts import digest_bytes

_REPORT: Final = "docs/implementation/retained-evidence/m71a-copy-roster-entry-20261224/report.json"
_MANIFEST: Final = "b660f70e4b5c41841fe2c12e694ca5b8ce30e13a7a402e20070fc424c5781ba2"


def _replay(root: Path, selected: composition_copy_member._Member, inputs: dict[Path, bytes]) -> dict[str, Any]:
    """Reconstruct the selected probe ELF and strictly replay its actual words and authority."""
    record, reference = composition_copy._retained_report(root, inputs, _REPORT, _MANIFEST)
    assembly = composition_copy._capture(inputs, (root / _REPORT).with_name("copy-service.s.txt"),
                                        record["assembly_sha256"])
    if (assembly != selected.assembly or digest_bytes(selected.text) != record["text_sha256"]
            or record["configuration_sha256"] != selected.details["configuration_sha256"]
            or record["scope"] != "protected-copy-roster-entry-probe" or record["production_admission"] is not False):
        raise ValueError("installed copy member differs from the protected entry probe")
    placement = selected.details["placement"]
    row = record["results"][placement]
    raw = composition_copy_install._member(root, inputs, f"{placement}.log.gz", row["log_sha256"], replay=_REPORT)
    lines = raw.decode().splitlines()
    config = copy_service.configuration(root)
    case = composition_copy_probe._case(selected, config, guard=False)
    code, data, client, service = case.loads.segments
    entries = {code.address: "copy-switcher", client.address: "copy-client", service.address: "copy-service"}
    text = image.ExecutableImage(tuple((s.address, s.data) for s in case.loads.segments if s.flags & image.PF_X))
    seen = boot.project(lines, entries, case.tohost, image_word=text.word, strict_trace=True)
    expected = row["expected"]
    if (seen.instruction_findings or seen.trace_finding is not None or seen.console
            or boot.boot_order(seen.events, {"members": [{"id": name} for name in entries.values()]})
            or seen.htif_exit != 0 or boot.verdict_code(seen.verdict) != 0 or row["htif_exit"] != 0
            or row["guard_control"] is not False or row["capture_replayed"] is not True
            or expected != {"image_sha256": digest_bytes(case.blob), "console_sha256": digest_bytes(seen.console),
                            "trace_digest": seen.trace_digest, "retired": seen.retired,
                            "event_sha256": seen.event_sha256, "events": len(seen.events)}):
        raise ValueError("copy roster entry fixture image, trace or verdict differs")
    target = selected.details["public_abi_addresses"][copy_activation.CALLS[0]]
    prefix = selected.details["entry_bytes"]
    composition_copy_probe._jump(trace.normalize_commit(lines), service.address, prefix, target, None)
    observed = copy_switch_trace.observe(case.loads, case.offsets, selected.text, config, lines, None,
                                         service_prefix=prefix)
    if (row["entry"] != service.address or row["target"] != target
            or observed["calls"][0]["sentry"] != selected.details["required_start_sentry"]
            or composer.canonical_bytes(observed) != composer.canonical_bytes(row["observed"])
            or composition_copy_handoff._memory(data, lines) != row["memory"]):
        raise ValueError("copy roster entry probe transfer, authority or memory differs")
    return {"scope": record["scope"], "report": reference, "observed_sentry": observed["calls"][0]["sentry"],
            "fixture_image_sha256": expected["image_sha256"], "trace_digest": seen.trace_digest,
            "retired": seen.retired, "fresh_execution": False}


def inspect(root: Path, source: str, record: object, outputs: dict[str, bytes], graph: bytes,
            image_ref: dict[str, str]) -> dict[str, object]:
    """Require the real service in the roster and the same body, bounds and entry in the protected fixture."""
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    observation, selected = composition_copy_member._installed(root, source, record, outputs, graph, image_ref, inputs)
    probe = _replay(root, selected, inputs)
    composition.validate_build_record(root, source, record, outputs, graph, image_ref)
    composition_copy._stable(inputs)
    return {**observation, "kind": "installed-copy-observation", "copy": {**selected.details, "entry_probe": probe}}
