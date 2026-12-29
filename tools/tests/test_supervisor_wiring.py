# SPDX-License-Identifier: Apache-2.0
"""Rebuild the [scalar wiring](../vos/scalar_wiring.py#verify) on each source change."""

import json

from tests.harness import TOOLS, Case, ensure
from vos import (
    asm,
    boot_handoff,
    copy_notification,
    image,
    kernel_target,
    lifecycle_target,
    scalar_join,
    scalar_wiring,
    supervisor,
    supervisor_context,
    supervisor_image,
)
from vos.receipts import digest_bytes


def _source(*, image_manifest: bool = False, defect: str = "none") -> str:
    """Supply traps for the unexecuted C bodies. Keep all grant sites and both adapters."""
    root = TOOLS.parent
    windows = boot_handoff.timer_windows(root)
    bitmap = kernel_target.revocation_window(root, lifecycle_target.DATA_BASE)
    client = "vos_client_visit:\n    ebreak\n" if defect == "scheduled" else None
    source = scalar_join.source(root, "", "", "", windows, bitmap, 1 << 20, 1 << 19, defect,
                                generated_manifest=True, image_manifest=image_manifest, client=client)
    items = asm.Assembler(source).items
    calls = {i.args[0] for i in items if i.kind == "insn" and i.text == "call"}
    imports = calls - {i.text for i in items if i.kind == "label"}

    def stubs(prefix: str, namespace: str = "") -> str:
        return "".join(f"{name.removeprefix(namespace)}:\n    ebreak\n"
                       for name in sorted(imports) if name.startswith(prefix))

    return scalar_join.source(root, stubs("k_vos_", "k_"), stubs("s_vos_", "s_"), stubs("vos_copy_"),
                              windows, bitmap, 1 << 20, 1 << 19, defect, generated_manifest=True,
                              image_manifest=image_manifest, client=client)


def _build(source: str) -> bytes:
    assembler = asm.Assembler(source, text_base=lifecycle_target.TEXT_BASE,
                              data_base=lifecycle_target.DATA_BASE)
    return image.elf_bytes(*assembler.assemble())


def _refuse(source: str, elf: bytes, reason: str) -> None:
    try:
        scalar_wiring.verify(TOOLS.parent, source, elf)
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason!r}, got unrelated refusal: {error}")
        if "ELF" not in reason and "misplaced" not in reason:
            ensure("line " in str(error) and "text+" in str(error), f"missing grant site: {error}")
    else:
        raise AssertionError(f"accepted changed scalar grant: {reason}")


def supervisor_wiring() -> None:
    source = _source()
    elf = _build(source)
    sites = scalar_wiring.verify(TOOLS.parent, source, elf)
    send, pending, _ = copy_notification.layout(TOOLS.parent)
    ensure([(site["phase"], site["slot"], site["mask"]) for site in sites if site["base"] in (send, pending)]
           == [("copy", "c14", 7), ("copy", "c15", 3)], "interrupt file granted outside the active service")
    ensure([site["slot"] for site in sites if site["phase"] == "supervisor"]
           == ["c2", "c10", "c11", "c12", "mepcc"], "wrong supervisor context")
    ensure([site["slot"] for site in sites if site["phase"] == "idle"]
           == ["mepcc"], "idle copy retained authority")
    ensure(len({site["pc"] for site in sites}) == len(sites), "non-unique source of authority")
    _refuse(source, elf[:-1] + bytes([elf[-1] ^ 1]), "does not reproduce installed ELF")
    store = "    sc c20, 88(c19)\n"
    mask = "    li x5, 3\n    candperm c20, c20, x5\n" + store
    extent = supervisor_context.layout(TOOLS.parent)["ACK_BYTES"]
    writable = "\n".join(lifecycle_target._cap(20, "acknowledgment", extent, 7))
    mmio = "\n".join(lifecycle_target._cap(20, str(send), 8, 7))
    alias = "    sc c20, 112(c19)\n"
    load_fresh = "    li x5, fresh_roots\n    csetaddr c13, c18, x5"
    restart = "    ld x5, 24(c20)\n    li x6, 2\n    bne x5, x6, scalar_join_idle"
    idle = "    li x5, scalar_join_copy_idle\n"
    grant = "    li x5, acknowledgment\n    csetaddr c20, c18, x5\n    li x5, 256\n"
    for original, altered, reason in (
        (mask, mask.replace("x5, 3", "x5, 7"), "c11 installed acknowledgment mask 0x7"),
        (store, store + writable + "\n" + alias, "c14 installed acknowledgment mask 0x7"),
        (store, store + alias, "c14 installed acknowledgment mask 0x3"),
        (store, "", "missing supervisor grant c11"),
        (grant, grant.replace("acknowledgment", "request"), "c11 installed request"),
        (store, store + mmio + "\n" + alias, "c14 installed IMSIC.seteipnum mask 0x7"),
        (store, store + "    lc c20, 16(c31)\n" + alias, "c14 installed mtimecmp mask 0x7"),
        (store, store + "    sc c18, 112(c19)\n", "c14 retained bootstrap root"),
        ("    sc c30, 376(c31)", "    sc c31, 376(c31)", "expected ('sc', (30, 376, 31))"),
        ("    sd x0, 120(c31)\n", "    sd x0, 120(c31)\n    sc c18, 88(c31)\n",
         "unaccounted capability store"),
        ("    lc c20, 32(c31)\nlifecycle_bitmap_before_publish:",
         "    lc c20, 16(c31)\nlifecycle_bitmap_before_publish:", "expected ('lc', (20, 32, 31))"),
        ("    la c20, supervisor_text_base", "    la c20, scalar_join_copy_code",
         "private+88 installed scalar_join_copy_code"),
        ("    csealentry c20, c20\n", "", "expected ('csealentry'"),
        (load_fresh, load_fresh.replace("fresh_roots", "old_roots"), "fresh_roots expected"),
        ("    li x5, grant_slots + 24", "    li x5, grant_slots + 0", "fresh root 0 installed grant_slots"),
        (restart, restart.replace("li x6, 2", "li x6, 1"), "restart epoch expected"),
        ("    sd x10, 88(c19)", "    sd x0, 88(c19)", "expected ('sd', (10, 88, 19))"),
        ("    sc c20, 120(c19)\n", "    sc c20, 120(c19)\n    sc c20, 128(c19)\n",
         "c16 installed IMSIC.eip"),
        (idle, idle.replace("copy_idle", "copy_entry"), "mepcc installed scalar_join_copy_code"),
        ("    j vos_copy_partition_entry", "    j scalar_join_copy_idle", "expected ('cjal', (0,"),
        ("    j scalar_join_copy_idle", "    j scalar_join_copy_entry", "expected ('cjal', (0,"),
        ("scalar_join_install:\n", "    lc c20, 16(c31)\n" + alias + "scalar_join_install:\n",
         "c14 installed mtimecmp"),
        ("    sc cnull, 104(c19)\nlifecycle_policy_done:", "    sc c18, 104(c19)\nlifecycle_policy_done:",
         "expected ('sc', (0, 104, 19))"),
        ("    lc c31, 248(c31)\n    fence.t\nvos_restore_end:",
         "    lc c31, 16(c31)\n    fence.t\nvos_restore_end:", "expected ('lc', (31, 248, 31))"),
        ("request:\n    .space 512", "request:\n    .space 8", "misplaced scalar object acknowledgment"),
    ):
        ensure(source.count(original) == 1, f"ambiguous mutation site: {original!r}")
        mutant = source.replace(original, altered)
        rebuilt = _build(mutant)
        ensure(elf != rebuilt, f"unchanged scalar image: {reason}")
        _refuse(mutant, rebuilt, reason)
    ensure(scalar_wiring.verify(TOOLS.parent, source, _build(source)) == sites,
           "restored source did not restore the grant witnesses")


def supervisor_image_wiring() -> None:
    root = TOOLS.parent
    snapshot = supervisor.checked_manifest(root)
    policy = lifecycle_target.manifest_bytes(json.loads(snapshot["manifest.json"])["payload"])
    for control in ("none", "interrupted", "scheduled"):
        source = _source(image_manifest=True, defect=control)
        built, elf = scalar_wiring.assemble(source, policy)
        sites = scalar_wiring.verify(root, source, elf, manifest=policy)
        base = lifecycle_target.IMAGE_MANIFEST_BASE
        ensure([(site["phase"], site["slot"], site["length"], site["mask"]) for site in sites if site["base"] == base]
               == [("reset", "manifest c11", 512, 3), ("supervisor", "c10", 512, 3)],
               "kernel and supervisor must read one exact manifest")
        binding = supervisor_image.verify(root, elf, image_sha256=digest_bytes(elf), address=base,
                                          size=512, checked_snapshot=snapshot,
                                          section_name=lifecycle_target.IMAGE_MANIFEST_SECTION)
        ensure(binding["authenticated_boot"] is False and "k_vos_join_manifest" not in built.symbols
               and ("vos_copy_partition_interrupted" in built.symbols) == (control != "none")
               and ("scalar_visit_deadline" in built.symbols) == (control == "scheduled"),
               "wrong installed producer or recovery cut")
        changes = [
                ("li x5, 3\n    candperm c11, c11, x5", "li x5, 7\n    candperm c11, c11, x5", "manifest c11"),
                ("li x12, 0x1\n    call k_vos_kernel_effect_init",
                 "li x12, 0x2\n    call k_vos_kernel_effect_init", "initial epoch"),
                ("call k_vos_join_bind", "call k_vos_kernel_effect_init", "expected ('cjal'")]
        if control == "scheduled":
            changes += [
                ("li x5, 3\n    candperm c13, c13, x5", "li x5, 7\n    candperm c13, c13, x5", "c13 installed"),
                ("li x5, client_destination", "li x5, service_state + 72", "c11 installed"),
                ("la c20, client_entry", "la c20, scalar_join_copy_code", "client sentry installed"),
                ("cclear 1, 0xfffc", "cclear 1, 0xfff8", "expected ('cclear'"),
                ("scalar_client_scrub:\n    sc cnull, 0(c20)", "scalar_client_scrub:\n    sc c18, 0(c20)",
                 "expected ('sc'")]
        for original, altered, diagnostic in changes:
            ensure(source.count(original) == 1, f"ambiguous image mutation: {original}")
            mutant = source.replace(original, altered)
            _, changed = scalar_wiring.assemble(mutant, policy)
            ensure(changed != elf, "image control did not change the installed ELF")
            try:
                scalar_wiring.verify(root, mutant, changed, manifest=policy)
            except ValueError as error:
                ensure(diagnostic in str(error), f"wrong reboot wiring refusal: {error}")
            else:
                raise AssertionError(f"accepted changed manifest grant: {diagnostic}")


def cases() -> list[Case]:
    return [Case("scalar grants bind reset, retirement, restart and restore slots", supervisor_wiring),
            Case("read-only scalar policy grants and actual recovery sites", supervisor_image_wiring)]
