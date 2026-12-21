# SPDX-License-Identifier: Apache-2.0
"""Compare the [receiver projection](../../proofs/PairedInbox.v#replay) with host effects."""

import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from functools import partial
from itertools import product
from pathlib import Path

from tests.harness import Case, ensure
from tests.test_paired_inbox import BACK, SUPPLY, TX, _reject, _restart
from vos import env, proof_staging, toolenv
from vos.cli.proofs import STRICT
from vos.paired_inbox import (
    Delivery,
    Document,
    RefusalError,
    Request,
    Slot,
    Transaction,
    Transfer,
    _encode,
)

ROOT = Path(__file__).resolve().parents[2]
NAMES = {name: index for index, name in enumerate(sorted({
    value for endpoint in (TX.sender, TX.receiver) for value in
    (endpoint.device, endpoint.principal, endpoint.image, endpoint.inbox)
}), 1)}


def _request(request: Request) -> str:
    tx = request.transaction
    a, b = tx.sender, tx.receiver
    fields = (a.device, a.principal, a.image, b.device, b.principal, b.image, b.inbox)
    identities = " ".join(str(NAMES[name]) for name in fields)
    return f"(Build_Request {identities} {tx.epoch} {request.snapshot})"


def _document(document: Document) -> str:
    payload = "; ".join(f"Byte.x{byte:02x}" for byte in document.content)
    return f"(Build_Document {_request(document.request)} [{payload}])"


@dataclass(frozen=True)
class Observation:
    admitted: Request
    actions: list[str]
    effects: list[str]
    stored: Document | None


def _observe(tx: Transaction, variant: str) -> Observation:
    request = Request(tx, 8)
    doc = Document(request, b"\x00A" if tx == TX else b"B\xff")
    policy = replace(request, snapshot=9) if variant == "wrong" else request
    link = Transfer(tx, doc, policy, SUPPLY, SUPPLY)
    sender, receiver = tx.sender, tx.receiver
    link.reserve(sender, doc)
    link.reserve(receiver)
    actions = ["Reserve"]
    effects: list[str] = []
    frame = link.emit()
    authentic = variant != "forged"
    actions.append(f"Deliver {str(authentic).lower()} {_document(doc)}")
    if not authentic:
        _reject(partial(link.receive, replace(frame, tag=object())), "unauthenticated frame")
    elif variant == "wrong":
        _reject(partial(link.receive, frame), "unapproved publication")
    else:
        link.receive(frame)
    if variant == "late":
        link.advance()
        actions.append("Deadline")
    elif variant == "interrupted":
        _restart(link, receiver)
        actions.append("Restart")
    elif variant == "cancelled":
        link.revoke(receiver)
        actions.append("Revoke")
    for _ in range(2):
        actions.append("Publish")
        try:
            link.publish()
        except RefusalError:
            continue
        stored = link.head(receiver).inbox
        if stored is None:
            raise AssertionError("missing host effect after publication")
        effects.insert(0, f"Write {_document(stored)}")
    if variant != "late":
        link.advance()
        actions.append("Deadline")
    if variant == "lost":
        link.emit()
        _restart(link, receiver)
        actions.append("Restart")
        link.advance()
        link.reserve(sender)
        link.reserve(receiver)
        link.receive(link.emit())
        link.advance()
    if variant not in ("cancelled", "interrupted"):
        actions.append(f"Ask {_request(request)}")
        link.receive(link.emit())
        if link.delivery is Delivery.COMMITTED:
            effects.insert(0, f"Success {_request(request)}")
    link.advance()
    if variant != "lost":
        link.advance()
        link.advance()
    link.retire(receiver)
    actions.append("Fence")
    return Observation(policy, actions, effects, link.head(receiver).inbox)


def _messages() -> list[str]:
    """Check host prefixes against Gallina. Keep the fixed zero suffix out of proof terms."""
    lines: list[str] = []
    for index, (tx, slot) in enumerate(product((TX, BACK), Slot)):
        doc = Document(Request(tx, 257), b"\x00A" if tx == TX else b"B\xff")
        body = _encode(slot, doc if slot is Slot.DATA else doc.request)
        used = 13 + (len(doc.content) if slot is Slot.DATA else 0)
        ensure(len(body) == slot.size and not any(body[used:]), "bad zero suffix")
        ensure(_encode(slot, None) == bytes(slot.size), "bad private cover")
        bits = "; ".join("true" if bit == "1" else "false"
                         for value in body[:used] for bit in f"{value:08b}")
        lines.append(f"Example envelope_{index} : message {slot.name.title()} {_document(doc)}"
                     f" = [{bits}] := eq_refl.")
    return lines


def _source(rows: list[Observation]) -> str:
    lines = ["From Stdlib Require Import List.", "Import ListNotations.",
             "Require Import PairedInbox PairedTranscript.", *_messages()]
    for index, row in enumerate(rows):
        actions = "; ".join(row.actions)
        effects = "; ".join(row.effects)
        value = _document(row.stored) if row.stored is not None else ""
        lines.append(f"Definition case_{index} := replay {_request(row.admitted)} [{actions}].")
        lines.append(f"Example observed_{index} : (inbox (fst case_{index}), snd case_{index})"
                     f" = ([{value}], [{effects}]) := eq_refl.")
    return "\n".join(lines) + "\n"


def _comparison() -> None:
    variants = ("normal", "lost", "late", "interrupted", "cancelled", "wrong", "forged")
    rows = [_observe(tx, variant) for tx, variant in product((TX, BACK), variants)]
    first = rows[0]
    if first.stored is None:
        raise AssertionError("positive control lacks a committed document")
    changed = replace(first, stored=replace(first.stored, content=b"\x00B"))
    base = toolenv.environment(ROOT, sys.platform).parent / "paired-inbox-comparison"
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="unit-", dir=base) as directory:
        stage = Path(directory)
        staged = proof_staging.stage(ROOT, stage, ("PairedTranscript.v",))
        compiler = [*env.rocq_command(), "-q", *STRICT]
        comparison = stage / "InboxComparison.v"
        comparison.write_text(_source(rows), encoding="utf-8", newline="")
        for source in (*staged.sources, comparison):
            result = subprocess.run([*compiler, source.name], cwd=stage, text=True,
                                    capture_output=True, timeout=90, check=False)
            ensure(result.returncode == 0, f"failed {source.name}: {result.stderr}")
        checked = subprocess.run([*env.rocqchk_command(), "-silent", "InboxComparison"],
                                 cwd=stage, capture_output=True, text=True, timeout=120, check=False)
        ensure(checked.returncode == 0, f"inbox kernel replay failed: {checked.stderr}")
        mismatch = stage / "ChangedContent.v"
        mismatch.write_text(_source([changed]), encoding="utf-8", newline="")
        rejected = subprocess.run([*compiler, mismatch.name], cwd=stage,
                                  capture_output=True, text=True, timeout=90, check=False)
        ensure(rejected.returncode != 0 and "eq_refl" in rejected.stderr,
               f"changed inbox content did not fail conversion: {rejected.stderr}")
        staged.validate(ROOT)


def cases() -> list[Case]:
    return [Case("locked-receiver-replay", _comparison, lane="toolchain")]
