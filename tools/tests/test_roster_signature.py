# SPDX-License-Identifier: Apache-2.0
"""Independent binding controls on the [retained image](../../docs/implementation/retained-evidence/m71-single-image-20261230/manifest.json)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import authenticated_kernel_boot as handoff
from vos import composition_roster_image, image, roster_signature
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

_CAPTURE = TOOLS.parent / "docs/implementation/retained-evidence/m71-single-image-20261230"


def _refused(operation: Callable[[], object], reason: str) -> None:
    try:
        operation()
    except ValueError as error:
        ensure(reason in str(error), f"unexpected refusal: {error}")
        return
    raise AssertionError(f"missing refusal: {reason}")


def _capture() -> None:
    manifest = json.loads((_CAPTURE / "manifest.json").read_bytes(), object_pairs_hook=unique_object)
    def read(name: str) -> bytes:
        data = gzip.decompress((_CAPTURE / name).read_bytes())
        ensure(digest_bytes(data) == manifest["files"][name]["sha256"], f"changed {name}")
        return data

    raw = read("report.json.gz")
    captured = read("roster.elf.gz")
    profile = read("profile.json.gz")
    report = json.loads(raw, object_pairs_hook=unique_object)
    ensure(digest_bytes(captured) == report["expected"]["image_sha256"], "capture image changed")
    ensure(digest_bytes(profile) == report["configuration_sha256"], "capture profile changed")
    payload = bytes(image.read_only_section(captured, ".boot_snapshot").data)
    layout = handoff._decode(payload)
    # Preserve historical input hashes while checking the actual live graph and policy bytes.
    policy, graph, current = composition_roster_image.load_checked_tables(TOOLS.parent)
    tables = policy, graph, {**current, **{key: report["tables"][key]
                                          for key in ("manifest_json_sha256", "graph_input_sha256")}}
    with patch.object(composition_roster_image, "load_checked_tables", return_value=tables):
        target, identities = roster_signature._bind(TOOLS.parent, raw, captured, profile, digest_bytes(raw))
    result = _CAPTURE.parent / "m71-target-signature-20261230/target.json"
    verified = json.loads(result.read_bytes(), object_pairs_hook=unique_object)
    ensure(all(verified[key] == value for key, value in identities.items()), "changed target bindings")
    cases = (("pass", None, 0), ("snapshot", handoff.SNAPSHOT, 91), ("signature", handoff.SIGNATURE, 90))
    for row, (name, base, code) in zip(verified["cases"], cases, strict=True):
        variant = target if base is None else handoff._flip_load(target, base)
        ensure(row["image_sha256"] == digest_bytes(variant) and row["htif_exit"] == code and row["mode"] == name,
               f"retained target verdict differs for {name}")
    ensure(report["full_roster"] is False and report["production_admission"] is False, "promoted a probe")
    _refused(lambda: roster_signature._bind(TOOLS.parent, raw, captured, profile, "0" * 64), "identity")
    _refused(lambda: roster_signature._bind(TOOLS.parent, raw, captured + b"x", profile, digest_bytes(raw)),
             "execution binding")
    for mode, reason in (("entry", "entry or HTIF"), ("activation", "call differs"),
                         ("event", "coverage differs"), ("word", "structure differs"),
                         ("layout", "inventory differs")):
        changed = deepcopy(report)
        if mode == "entry":
            changed["entries"]["supervisor"] += 4
        elif mode == "activation":
            changed["observations"]["copy"]["calls"][1]["sentry"]["cursor"] += 4
        elif mode == "event":
            changed["observations"]["events"].pop()
        elif mode == "word":
            changed["installed_copy_structure"]["word_count"] -= 1
        else:
            changed["payload"][-1]["bytes"] -= 4
        _refused(lambda record=changed: roster_signature._check_payload(record, payload, layout), reason)


def cases() -> list[Case]:
    return [Case("roster_signed_capture_binding", _capture)]
