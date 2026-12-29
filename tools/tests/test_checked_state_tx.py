# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for [checked_state_tx.py](../vos/checked_state_tx.py)."""

import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests import test_package_admission as pa_fixtures
from tests.harness import Case, ensure
from vos import package_admission
from vos.checked_state_tx import (
    AuthenticatedGenerationAnchor,
    CheckedSlots,
    CheckedStateTxError,
    GenerationRootRecord,
    Selection,
    empty_checked_set,
)


def _h(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _lifecycle_reuse_and_refusals() -> None:
    with tempfile.TemporaryDirectory(prefix="checked-state-tx-") as tmp:
        root = Path(tmp)
        pkg_a = pa_fixtures._artifact(root, "pkg-a")
        pkg_b = pa_fixtures._artifact(root, "pkg-b")
        pkg_b2 = pa_fixtures._artifact(root, "pkg-b", changed="code")

        ctx_v1 = pa_fixtures._context(pkg_a)
        ctx_v2 = pa_fixtures._context(pkg_a, checker=_h("checker-v2"))

        empty = empty_checked_set()
        gen1 = GenerationRootRecord(
            generation=1,
            image_sha256=_h("img-1"),
            generation_sha256=_h("gen-1"),
            checked_root=hashlib.sha256(empty).hexdigest(),
            predecessor_root=None,
        )
        anchor = AuthenticatedGenerationAnchor(b"0123456789abcdef0123456789abcdef", gen1, empty)
        calls: dict[str, int] = {"package": 0, "layout": 0, "linkage": 0, "generation": 0}

        def make_checkers(expected_ctx: package_admission.ProofContext) -> package_admission.Checkers:
            def check_pkg(_art: object, _ctx: package_admission.ProofContext) -> bool:
                calls["package"] += 1
                return True

            def check_layout(_req: package_admission.Request, _img: bytes, _gen: bytes) -> bool:
                calls["layout"] += 1
                return True

            def check_link(_reqs: tuple[package_admission.Request, ...], _img: bytes, _gen: bytes) -> bool:
                calls["linkage"] += 1
                return True

            def check_gen(_reqs: tuple[package_admission.Request, ...], _img: bytes, _gen: bytes) -> bool:
                calls["generation"] += 1
                return True

            return package_admission.Checkers(
                package=check_pkg,
                layout=check_layout,
                generation=check_gen,
                context=lambda _art: expected_ctx,
                linkage=check_link,
            )

        # Gen 1 -> Gen 2: both packages checked fresh, interrupted once, then committed.
        reqs2 = pa_fixtures._requests((pkg_a, pkg_b), (ctx_v1, ctx_v1), base=0x80000000)
        img2 = pa_fixtures._image(root, reqs2)
        staged2 = anchor.stage_successor(anchor.current_root_digest, reqs2, img2, b"gen-2-desc", make_checkers(ctx_v1))
        ensure(calls["package"] == 2 and calls["layout"] == 2 and calls["linkage"] == 1 and calls["generation"] == 1,
               f"unexpected gen2 checker counts: {calls}")
        ensure(len(staged2.candidate.reused) == 0, "gen2 must have zero prior reuse")

        try:
            anchor.commit_staged(staged2, interrupt_before_publish=True)
        except CheckedStateTxError as error:
            ensure("interrupted" in str(error), f"unexpected interrupt message: {error}")
        else:
            raise AssertionError("interrupted commit must fail")
        recovered = anchor.reboot_recover()
        ensure(recovered.generation == 1 and recovered.digest() == gen1.digest(), "reboot must preserve gen1")

        staged2b = anchor.stage_successor(anchor.current_root_digest, reqs2, img2, b"gen-2-desc", make_checkers(ctx_v1))
        rec2 = anchor.commit_staged(staged2b)
        ensure(rec2.generation == 2, "gen2 committed")
        ensure(anchor.reboot_recover() == rec2, "gen2 survives reboot")

        # Gen 2 -> Gen 3: pkg_a unchanged (reused!), pkg_b replaced by pkg_b2 (checked fresh!),
        # layout/TAL + linkage + generation STILL run fresh for ALL members.
        calls = {"package": 0, "layout": 0, "linkage": 0, "generation": 0}
        reqs3 = pa_fixtures._requests((pkg_a, pkg_b2), (ctx_v1, ctx_v1), base=0x80002000)
        img3 = pa_fixtures._image(root, reqs3)
        staged3 = anchor.stage_successor(rec2.digest(), reqs3, img3, b"gen-3-desc", make_checkers(ctx_v1))
        ensure(calls["package"] == 1, f"only changed pkg_b2 should run package checker, got {calls}")
        ensure(calls["layout"] == 2 and calls["linkage"] == 1 and calls["generation"] == 1,
               f"fresh layout/linkage/generation must still run for all members: {calls}")
        ensure(len(staged3.candidate.reused) == 1 and staged3.candidate.reused[0][0] == pkg_a.identity,
               "unchanged pkg_a must be reused")
        rec3 = anchor.commit_staged(staged3)
        ensure(rec3.generation == 3, "gen3 committed")

        # Refusal 1: wrong booted root.
        try:
            anchor.restore_current(_h("wrong-boot-root"))
        except CheckedStateTxError as error:
            ensure("booted root" in str(error), str(error))
        else:
            raise AssertionError("wrong boot root must be refused")

        # Refusal 2: forged prior checked-set bytes.
        try:
            anchor.restore_current(rec3.digest(), empty)
        except CheckedStateTxError as error:
            ensure("refused" in str(error), str(error))
        else:
            raise AssertionError("forged prior snapshot must be refused")

        # Refusal 3: stale checker context.
        try:
            anchor.stage_successor(rec3.digest(), reqs3, img3, b"gen-4-desc", make_checkers(ctx_v2))
        except CheckedStateTxError as error:
            ensure("trusted current context" in str(error), str(error))
        else:
            raise AssertionError("stale proof context must be refused")

        # Refusal 4: forged staged transaction commit.
        from dataclasses import replace
        forged_stage = replace(staged3, mac_hex="0" * 64)
        try:
            anchor.commit_staged(forged_stage)
        except CheckedStateTxError:
            pass
        else:
            raise AssertionError("forged/stale staged commit must be refused")


class _Boot:
    def __init__(self) -> None:
        self.selected: Selection | None = None
        self.cut = ""

    def current(self) -> Selection | None:
        return self.selected

    def publish(self, expected: Selection | None, successor: Selection) -> bool:
        if self.cut == "before" or self.selected != expected:
            return False
        self.selected = successor
        if self.cut == "after":
            raise OSError("cut after selection")
        return True


def _persistent_publication() -> None:
    with tempfile.TemporaryDirectory(prefix="checked-slots-") as tmp:
        root = Path(tmp)
        boot = _Boot()
        key = b"host-test-boot-key"
        first = CheckedSlots(root, key, boot).initialize(b"original", b"boot")
        artifact = pa_fixtures._artifact(root, "service")
        context = pa_fixtures._context(artifact)
        requests = pa_fixtures._requests((artifact,), (context,))
        image = pa_fixtures._image(root, requests)
        checks = pa_fixtures._Checks({artifact.identity: context})

        def install() -> Selection:
            return CheckedSlots(root, key, boot).install(first, requests, image, b"next", checks.checkers())

        def unchanged() -> None:
            ensure(boot.current() == first, "interruption advanced selection")
            ensure(CheckedSlots(root, key, boot).restore(first).snapshot == empty_checked_set(),
                   "uncommitted packages survived reboot")

        with patch.object(Path, "replace", side_effect=OSError("cut before replacement")):
            pa_fixtures._refused(install, "cut before replacement")
        unchanged()
        ensure(not (root / "checked-b").exists(), "failed replacement installed a slot")
        ensure(not list(root.glob(".checked-*.tmp")), "pending slot leaked")
        boot.cut = "before"
        pa_fixtures._refused(install, "refused publication")
        unchanged()
        pending = root / "checked-b"
        ensure(pending.is_file(), "missing unselected candidate")
        checks.linkage_ok = False
        pa_fixtures._refused(install, "linkage checks refused")
        unchanged()
        checks.linkage_ok = True
        original_replace = Path.replace

        def corrupt(path: Path, target: Path) -> Path:
            installed = original_replace(path, target)
            installed.write_bytes(installed.read_bytes()[:-1])
            return installed

        boot.cut = ""
        with patch.object(Path, "replace", corrupt):
            pa_fixtures._refused(install, "initial checked set")
        unchanged()
        boot.cut = "after"
        pa_fixtures._refused(install, "cut after selection")
        second = boot.current()
        if second is None or second.generation != 2:
            raise AssertionError("cut after publication did not recover successor")
        boot.cut = ""
        pa_fixtures._refused(install, "stale boot selection")
        pa_fixtures._refused(lambda: CheckedSlots(root, key, boot).initialize(image, b"changed"),
                             "stale boot selection")
        pa_fixtures._refused(lambda: CheckedSlots(root, key[::-1], boot).restore(second),
                             "authentication failed")
        fresh = CheckedSlots(root, key, boot)
        prior = fresh.restore(second)
        saved = pending.read_bytes()
        for offset in (0, 8, 16, 48, 80, 112, 144, 176, len(saved) - 1):
            changed = bytearray(saved)
            changed[offset] ^= 1
            pending.write_bytes(changed)
            try:
                fresh.restore(second)
            except CheckedStateTxError:
                pass
            else:
                raise AssertionError(f"accepted corrupt slot at {offset}")
        pending.write_bytes(saved)
        moved = pa_fixtures._requests((artifact,), (context,), base=0x80010000)
        relocated = pa_fixtures._image(root, moved)
        after = pa_fixtures._Checks({artifact.identity: context})
        third = fresh.install(second, moved, relocated, b"third", after.checkers())
        ensure(third.generation == 3 and not after.packages and after.layouts == [0x80010000]
               and after.linkages == after.generations == [b"third"], "incorrect reuse on new layout")
        ensure(CheckedSlots(root, key, boot).restore(third).snapshot == prior.snapshot,
               "unchanged package lost after two slot changes")
        pa_fixtures._refused(lambda: package_admission.prepare_generation(
            moved, relocated, b"third", after.checkers(), prior=prior), "stale boot selection")


def _restaging_invalidates_handles() -> None:
    with tempfile.TemporaryDirectory(prefix="checked-prepare-") as tmp:
        root = Path(tmp)
        artifact = pa_fixtures._artifact(root, "worker")
        context = pa_fixtures._context(artifact)
        requests = pa_fixtures._requests((artifact,), (context,))
        image = pa_fixtures._image(root, requests)
        checks = pa_fixtures._Checks({artifact.identity: context})
        empty = empty_checked_set()
        record = GenerationRootRecord(1, _h("image"), _h("description"), hashlib.sha256(empty).hexdigest(), None)
        anchor = AuthenticatedGenerationAnchor(b"host-test-boot-key", record, empty)
        old = anchor.stage_successor(record.digest(), requests, image, b"new", checks.checkers())
        replacement = anchor.stage_successor(record.digest(), requests, image, b"new", checks.checkers())
        pa_fixtures._refused(lambda: anchor.commit_staged(old), "no matching")
        checks.generation_ok = False
        pa_fixtures._refused(lambda: anchor.stage_successor(record.digest(), requests, image,
                                                             b"other", checks.checkers()), "schedule checks")
        pa_fixtures._refused(lambda: anchor.commit_staged(replacement), "no matching")
        ensure(anchor.reboot_recover() == record, "restaging altered committed generation")


def _ordinary_slot_required() -> None:
    with tempfile.TemporaryDirectory(prefix="checked-path-") as tmp:
        root = Path(tmp)
        slots = CheckedSlots(root, b"host-test-boot-key", _Boot())
        first = slots.initialize(b"initial", b"boot")
        live = root / "checked-a"
        spare = root / "checked-b"
        live.rename(spare)
        try:
            live.symlink_to(spare)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
            # Windows hosts without link creation rights still exercise a non-file.
            live.mkdir()
        pa_fixtures._refused(lambda: slots.restore(first), "ordinary file")


def cases() -> list[Case]:
    return [
        Case("checked_state_tx_ordinary_live_slot", _ordinary_slot_required),
        Case("checked_state_tx_disk_reopen_and_publication_cuts", _persistent_publication),
        Case("checked_state_tx_restage_and_refusal", _restaging_invalidates_handles),
        Case("checked_state_tx_lifecycle_and_refusals", _lifecycle_reuse_and_refusals),
    ]
