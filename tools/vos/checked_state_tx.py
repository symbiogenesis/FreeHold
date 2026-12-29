# SPDX-License-Identifier: Apache-2.0
"""Authenticated checked-state transaction adapter for M7.1c and M6.10.

Implements [the checked-state reuse transaction](../../docs/implementation/contracts/production-admission.md#fixed-artifacts-and-authenticated-checking-reuse)
on top of [package_admission.py](package_admission.py), binding prior checked sets to
the current booted generation root and requiring atomic publication of successor roots
without mutating committed state on refusal or crash interruption.
"""

import hashlib
import hmac
import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from vos import package_admission
from vos.atomic import atomic_path
from vos.composer import canonical_bytes

if TYPE_CHECKING:
    from pathlib import Path

_PAYLOAD = struct.Struct("<8sQ32s32s32s")
_MAGIC = b"VOSCHK1\0"
_DIGEST = hashlib.sha256().digest_size
_SLOT_LIMIT = (_PAYLOAD.size + 2 * _DIGEST + package_admission._HEADER_BYTES
               + package_admission.MAX_CHECKED_PACKAGES * package_admission._ENTRY_BYTES)


class CheckedStateTxError(ValueError):
    """Raised when checked-state restoration, staging, or atomic publication fails."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class GenerationRootRecord:
    """Canonical generation root binding anti-rollback generation and checked-set root."""

    generation: int
    image_sha256: str
    generation_sha256: str
    checked_root: str
    predecessor_root: str | None

    def publication_payload(self) -> bytes:
        """Encode the [native handoff](../../docs/implementation/contracts/object-transactor.md#checked-package-handoff)."""
        if type(self.generation) is not int or not 1 <= self.generation < 1 << 64:
            raise CheckedStateTxError("generation must be a positive uint64")
        return _PAYLOAD.pack(_MAGIC, self.generation, _digest_bytes(self.image_sha256),
                             _digest_bytes(self.generation_sha256), _digest_bytes(self.checked_root))

    def canonical_bytes(self) -> bytes:
        return canonical_bytes({
            "schema_version": 1,
            "generation": self.generation,
            "image_sha256": self.image_sha256,
            "generation_sha256": self.generation_sha256,
            "checked_root": self.checked_root,
            "predecessor_root": self.predecessor_root,
        })

    def digest(self) -> str:
        return _sha256(self.canonical_bytes())


@dataclass(frozen=True)
class StagedTransaction:
    """Private staged successor waiting for atomic generation-root publication."""

    tx_id: str
    base_generation: int
    base_root_digest: str
    record: GenerationRootRecord
    candidate: package_admission.Candidate
    mac_hex: str


class AuthenticatedGenerationAnchor:
    """Trusted current-generation adapter and A/B checked-state transaction store.

    Models the protected transactor boundary (M5.4/M7.1c): the booted generation's
    authenticated root is the sole trust anchor for restoring prior checked verdicts.
    Staged candidates remain private until explicit atomic commit; an interrupted
    commit leaves the predecessor intact and yields no reusable successor state.
    """

    def __init__(self, boot_key: bytes, initial_record: GenerationRootRecord,
                 initial_checked_set: bytes) -> None:
        if type(boot_key) is not bytes or len(boot_key) < 16:
            raise CheckedStateTxError("boot authentication key must be at least 16 bytes")
        if type(initial_record.generation) is not int or initial_record.generation < 1:
            raise CheckedStateTxError("initial generation must be a positive integer")
        if _sha256(initial_checked_set) != initial_record.checked_root:
            raise CheckedStateTxError("initial checked set does not match initial checked_root")
        self._key = boot_key
        self._committed_record = initial_record
        self._committed_mac = self._sign(initial_record)
        self._committed_checked_set = initial_checked_set
        self._history_roots: set[str] = {initial_record.digest()}
        self._staged: StagedTransaction | None = None

    def _sign(self, record: GenerationRootRecord) -> str:
        return hmac.digest(self._key, b"VOSGENROOT1" + record.canonical_bytes(), "sha256").hex()

    def verify_booted_root(self, expected_root_digest: str) -> GenerationRootRecord:
        """Verify the committed generation record against the booted trust anchor."""
        actual_digest = self._committed_record.digest()
        expected_mac = self._sign(self._committed_record)
        if not hmac.compare_digest(actual_digest, expected_root_digest):
            raise CheckedStateTxError("committed generation root differs from booted root")
        if not hmac.compare_digest(self._committed_mac, expected_mac):
            raise CheckedStateTxError("committed generation root authentication failed")
        if _sha256(self._committed_checked_set) != self._committed_record.checked_root:
            raise CheckedStateTxError("committed checked-set bytes disagree with committed root")
        return self._committed_record

    @property
    def current_record(self) -> GenerationRootRecord:
        return self._committed_record

    @property
    def current_root_digest(self) -> str:
        return self._committed_record.digest()

    @property
    def current_checked_set(self) -> bytes:
        return self._committed_checked_set

    def checked_set_root(self) -> str | None:
        """`package_admission.CurrentGeneration` protocol hook."""
        if not hmac.compare_digest(self._committed_mac, self._sign(self._committed_record)):
            raise CheckedStateTxError("authenticated current-generation MAC failed")
        return self._committed_record.checked_root

    def restore_current(self, booted_root_digest: str,
                        snapshot: bytes | None = None) -> package_admission.AuthenticatedState:
        """Authenticate the current booted generation and restore its prior checked state."""
        self.verify_booted_root(booted_root_digest)
        raw = self._committed_checked_set if snapshot is None else snapshot
        try:
            return package_admission.restore(raw, self)
        except package_admission.PackageAdmissionError as error:
            raise CheckedStateTxError(f"prior checked-state restore refused: {error}") from error

    def stage_successor(
        self,
        booted_root_digest: str,
        requests: Sequence[package_admission.Request],
        image: bytes,
        generation: bytes,
        checkers: package_admission.Checkers | None,
        *,
        prior_snapshot: bytes | None = None,
    ) -> StagedTransaction:
        """Run fresh checking with authenticated reuse and stage a private successor."""
        self.abort_staged()
        prior = self.restore_current(booted_root_digest, prior_snapshot)
        try:
            candidate = package_admission.prepare_generation(
                requests, image, generation, checkers, prior=prior)
        except package_admission.PackageAdmissionError as error:
            raise CheckedStateTxError(f"successor preparation refused: {error}") from error

        self.verify_booted_root(booted_root_digest)
        successor_record = GenerationRootRecord(
            generation=self._committed_record.generation + 1,
            image_sha256=candidate.image_sha256,
            generation_sha256=candidate.generation_sha256,
            checked_root=candidate.checked_root,
            predecessor_root=self._committed_record.digest(),
        )
        successor_digest = successor_record.digest()
        if successor_digest in self._history_roots:
            raise CheckedStateTxError("successor root replays a prior generation root")
        mac_hex = self._sign(successor_record)
        staged = StagedTransaction(
            tx_id=_sha256(b"VOSTX1" + successor_record.canonical_bytes()),
            base_generation=self._committed_record.generation,
            base_root_digest=self._committed_record.digest(),
            record=successor_record,
            candidate=candidate,
            mac_hex=mac_hex,
        )
        self._staged = staged
        return staged

    def commit_staged(self, staged: StagedTransaction, *,
                      interrupt_before_publish: bool = False) -> GenerationRootRecord:
        """Atomically publish the staged successor root, or preserve prior state on cut."""
        if self._staged is None or self._staged is not staged:
            raise CheckedStateTxError("no matching staged transaction is active")
        if (staged.base_generation != self._committed_record.generation
                or staged.base_root_digest != self._committed_record.digest()):
            self._staged = None
            raise CheckedStateTxError("staged transaction base generation is stale")
        if not hmac.compare_digest(staged.mac_hex, self._sign(staged.record)):
            self._staged = None
            raise CheckedStateTxError("staged transaction authentication failed")
        if _sha256(staged.candidate.checked_set) != staged.record.checked_root:
            self._staged = None
            raise CheckedStateTxError("staged checked-set bytes disagree with staged root")
        if staged.record.generation <= self._committed_record.generation:
            self._staged = None
            raise CheckedStateTxError("monotonic anti-rollback floor refused non-advancing generation")
        if interrupt_before_publish:
            self._staged = None
            raise CheckedStateTxError("commit interrupted before root publication; predecessor preserved")

        self._committed_record = staged.record
        self._committed_mac = staged.mac_hex
        self._committed_checked_set = staged.candidate.checked_set
        self._history_roots.add(staged.record.digest())
        self._staged = None
        return self._committed_record

    def abort_staged(self) -> None:
        """Discard any private staged successor without altering committed state."""
        self._staged = None

    def reboot_recover(self) -> GenerationRootRecord:
        """Simulate power-loss reboot: discard uncommitted staging, verify committed root."""
        self._staged = None
        return self.verify_booted_root(self._committed_record.digest())


def empty_checked_set() -> bytes:
    """Return the canonical empty `VOSPKG1` checked-package snapshot."""
    return package_admission._encode(frozenset())


def _digest_bytes(value: str) -> bytes:
    if not isinstance(value, str) or len(value) != 2 * _DIGEST or any(
            c not in "0123456789abcdef" for c in value):
        raise CheckedStateTxError("invalid generation digest")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class Selection:
    """Protected boot state. Slot parity alone never authorizes a record."""

    generation: int
    digest: str


class BootSelection(Protocol):
    """The sole publication point, outside the replaceable slot contents."""

    def current(self) -> Selection | None: ...

    def publish(self, expected: Selection | None, successor: Selection) -> bool: ...


@dataclass(frozen=True)
class _SelectedRoot:
    boot: BootSelection
    selected: Selection
    root: str

    def checked_set_root(self) -> str:
        if self.boot.current() != self.selected:
            raise CheckedStateTxError("stale boot selection")
        return self.root


class CheckedSlots:
    """Single-writer host adapter. The trusted caller serializes all slot writes."""

    def __init__(self, directory: Path, boot_key: bytes, boot: BootSelection) -> None:
        self._directory = directory
        self._key = boot_key
        self._boot = boot

    def _path(self, generation: int) -> Path:
        return self._directory / ("checked-a" if generation % 2 else "checked-b")

    def _read(self, expected: Selection) -> AuthenticatedGenerationAnchor:
        path = self._path(expected.generation)
        if not path.is_file(follow_symlinks=False):
            raise CheckedStateTxError("selected slot must be an ordinary file")
        with path.open("rb") as stream:
            raw = stream.read(_SLOT_LIMIT + 1)
        if len(raw) > _SLOT_LIMIT or len(raw) < _PAYLOAD.size + _DIGEST:
            raise CheckedStateTxError("invalid checked slot extent")
        magic, version, image, generation, checked = _PAYLOAD.unpack_from(raw)
        if magic != _MAGIC or version != expected.generation or version == 0:
            raise CheckedStateTxError("wrong checked slot version or format")
        offset = _PAYLOAD.size
        predecessor = None
        if version > 1:
            predecessor = raw[offset:offset + _DIGEST].hex()
            offset += _DIGEST
        record = GenerationRootRecord(version, image.hex(), generation.hex(), checked.hex(), predecessor)
        if record.digest() != expected.digest:
            raise CheckedStateTxError("checked slot differs from protected selection")
        tag = raw[offset:offset + _DIGEST]
        snapshot = raw[offset + _DIGEST:]
        anchor = AuthenticatedGenerationAnchor(self._key, record, snapshot)
        if not hmac.compare_digest(tag.hex(), anchor._committed_mac):
            raise CheckedStateTxError("checked slot authentication failed")
        anchor.restore_current(expected.digest)
        return anchor

    def _selected(self, expected: Selection) -> AuthenticatedGenerationAnchor:
        if self._boot.current() != expected:
            raise CheckedStateTxError("stale boot selection")
        anchor = self._read(expected)
        if self._boot.current() != expected:
            raise CheckedStateTxError("boot selection changed during restore")
        return anchor

    def restore(self, expected: Selection) -> package_admission.AuthenticatedState:
        """Keep reuse tied to the protected selection even after a later flip."""
        anchor = self._selected(expected)
        current = _SelectedRoot(self._boot, expected, anchor.current_record.checked_root)
        return package_admission.restore(anchor.current_checked_set, current)

    def _write(self, previous: Selection | None, anchor: AuthenticatedGenerationAnchor) -> Selection:
        record = anchor.current_record
        successor = Selection(record.generation, record.digest())
        payload = record.publication_payload()
        if record.predecessor_root is not None:
            payload += _digest_bytes(record.predecessor_root)
        raw = payload + bytes.fromhex(anchor._committed_mac) + anchor.current_checked_set
        if self._boot.current() != previous:
            raise CheckedStateTxError("stale boot selection before slot write")
        with atomic_path(self._path(record.generation)) as pending:
            with pending.open("wb") as stream:
                if stream.write(raw) != len(raw):
                    raise CheckedStateTxError("short checked slot write")
                stream.flush()
                os.fsync(stream.fileno())
            if self._boot.current() != previous:
                raise CheckedStateTxError("boot selection changed before replacement")
        self._read(successor)
        if self._boot.publish(previous, successor) is not True:
            raise CheckedStateTxError("protected selection refused publication")
        return successor

    def initialize(self, image: bytes, generation: bytes) -> Selection:
        """Provision an empty cache for an independently trusted initial boot."""
        empty = empty_checked_set()
        initial = GenerationRootRecord(1, _sha256(image), _sha256(generation), _sha256(empty), None)
        return self._write(None, AuthenticatedGenerationAnchor(self._key, initial, empty))

    def install(self, expected: Selection, requests: Sequence[package_admission.Request],
                image: bytes, generation: bytes, checkers: package_admission.Checkers) -> Selection:
        """Prepare on a private anchor, then read back the inactive slot before selection."""
        anchor = self._selected(expected)
        staged = anchor.stage_successor(expected.digest, requests, image, generation, checkers)
        anchor.commit_staged(staged)
        return self._write(expected, anchor)
