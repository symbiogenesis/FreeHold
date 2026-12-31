# SPDX-License-Identifier: Apache-2.0
"""Check the [six-member rebuild](../vos/roster_rebuild.py#run) on its installed bytes."""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from vos import (
    asm,
    boot_handoff,
    dialect,
    image,
    kernel_target,
    lifecycle_target,
    roster_rebuild,
    roster_signature,
    roster_target,
    roster_wiring,
    scalar_wiring,
    supervisor_manifest,
)
from vos import authenticated_kernel_boot as handoff


def _refuse(test: Callable[[], object], reason: str) -> None:
    try:
        test()
    except ValueError as error:
        ensure(reason in str(error), f"unexpected refusal: {error}")
        return
    raise AssertionError(f"accepted mutation: {reason}")


def _installed() -> None:
    report, payload = roster_rebuild.retained(TOOLS.parent, {})
    layout = handoff._decode(payload)
    sections = layout.sections
    rebuilt = image.elf_bytes(sections, layout.symbols, layout.entry)
    roster_rebuild.compare(payload, rebuilt)

    # A product replay must cover inactive bytes and writable initializers too.
    for index, section in enumerate(sections):
        tail = bytes([section.data[-1] ^ 1])
        changed = replace(section, data=section.data[:-1] + tail)
        altered = (*sections[:index], changed, *sections[index + 1:])
        blob = image.elf_bytes(altered, layout.symbols, layout.entry)
        _refuse(partial(roster_rebuild.compare, payload, blob), section.name)
    # Rehashed symbols must not move the advertised first entry to another valid word.
    name = "supervisor"
    swapped = layout.symbols | {name + "._start": (".text.supervisor", report["entries"][name] + 4)}
    redirected = image.elf_bytes(sections, swapped, layout.entry)
    _refuse(lambda: roster_rebuild.compare(payload, redirected), "metadata")
    changed_report = deepcopy(report)
    changed_report["entries"][name] += 4
    _refuse(lambda: roster_signature._check_payload(changed_report, redirected, handoff._decode(redirected)),
            "invalid installed entry")
    supervisor = next(s for s in sections if s.name == ".text.supervisor")
    for fact in ("saved_context_and_mepcc_cleared", "bitmap_and_fresh_roots", "resident_old_root_cleared",
                 "actual_fresh_bounded_entry", "timer_only_consumption", "post_replenish_epoch"):
        record = deepcopy(report)
        del record["observations"]["lifecycle"]["facts"][fact]
        _refuse(partial(roster_wiring.stages, record, supervisor), f"missing lifecycle authority observation: {fact}")
    for mode, reason in (("timing", "timer account"), ("release", "timer account"),
                         ("boot", "stage order"), ("late", "timer trap"), ("retire", "retirement"),
                         ("window", "read window"), ("slot", "storage and crypto"),
                         ("live", "storage and crypto"), ("writes", "read window"),
                         ("snapshot", "stale supervisor"), ("epoch", "current request"),
                         ("premature", "trusted timer"), ("clear", "clearing")):
        record = deepcopy(report)
        observed = record["observations"]
        life = observed["lifecycle"]
        windows = observed["resident"]["windows"]
        if mode == "timing":
            record["timer_account"]["padded_boundary_steps"] += 1
        elif mode == "release":
            life["release_instants"][1]["observed"] += 1
        elif mode == "boot":
            observed["transfers"].reverse()
        elif mode == "late":
            life["traps"][-1]["order"] = observed["transfers"][1][1]
        elif mode == "retire":
            life["retire_order"] = life["requests"][-1]["order"]
        elif mode == "window":
            windows[0]["close_order"] = windows[1]["open_order"]
        elif mode == "slot":
            windows[1]["slot"] = 0
        elif mode == "live":
            observed["resident"]["live_digests"] -= 1
        elif mode == "snapshot":
            life["requests"][-1]["prior_ack"] = life["acknowledgments"][1]["words"]
        elif mode == "epoch":
            life["acknowledgments"][-1]["words"][3] -= 1
        elif mode == "premature":
            life["acknowledgments"][1]["order"] = life["entries"][1]
        elif mode == "clear":
            life["acknowledgments"][2]["owned_zero"] = False
        else:
            windows[0]["common_stores"] += 1
        _refuse(partial(roster_wiring.stages, record, supervisor), reason)


def _storage() -> None:
    report, payload = roster_rebuild.retained(TOOLS.parent, {})
    layout = handoff._decode(payload)
    sections = layout.sections
    switch = next(s for s in sections if s.name == ".storage.switch")
    binding = report["entries"]["crypto-core"]

    def check(code: bytes) -> list[dict[str, int | str]]:
        changed = tuple(replace(s, data=code) if s is switch else s for s in sections)
        return roster_wiring.storage_sites(changed, tohost=layout.tohost, binding=binding)

    sites = check(switch.data)
    ensure(len({site["pc"] for site in sites}) == len(sites), "duplicate storage grant witnesses")
    ensure([site["role"] for site in sites if site["mask"] == 2] == ["crypto fixture", "0 input", "1 input"],
           "unexpected read-only storage grants")
    for site in sites:
        pc = int(site["pc"])
        offset = pc - switch.addr
        role = str(site["role"])
        if "cursor" in site:
            # Keep the right destination and permission code, remove sealing.
            word = dialect.encode("cmove", [7, 7], pc)
            reason = "csealentry"
        else:
            # Change the immediate preceding the permission mask.
            offset -= 4
            word = dialect.encode("addiw", [5, 0, int(site["mask"]) ^ 4], pc - 4)
            reason = role + " mask"
        code = bytearray(switch.data)
        code[offset:offset + 4] = word.to_bytes(4, "little")
        ensure(code != switch.data, f"unchanged control for {role}")
        _refuse(partial(check, bytes(code)), reason)

    def encoded(op: str, *args: int) -> bytes:
        return dialect.encode(op, list(args), 0).to_bytes(4, "little")

    for old, new, reason in (
            (encoded("sc", 7, 136, 31), encoded("sc", 7, 96, 31), "expected ('sc'"),
            (encoded("lc", 13, 112, 6), encoded("lc", 13, 120, 6), "expected ('lc'"),
            (encoded("cclear", 0, 0x837b), encoded("cclear", 0, 0x037b), "expected ('cclear'"),
            (encoded("addiw", 7, 0, 39), encoded("addiw", 7, 0, 40), "payload length"),
            (encoded("addiw", 7, 0, 164), encoded("addiw", 7, 0, 165), "receipt length"),
            (encoded("csetbounds", 12, 12, 13), encoded("csetbounds", 12, 12, 6), "expected ('csetbounds'"),
            (encoded("cgetlen", 5, 14), encoded("cgetlen", 5, 12), "expected ('cgetlen'"),
            (encoded("lc", 7, 56, 31), encoded("lc", 7, 48, 31), "expected ('lc'"),
            (encoded("sc", 7, 64, 30), encoded("sc", 7, 56, 30), "expected ('sc'"),
            (encoded("cclear", 0, 0x83f9), encoded("cclear", 0, 0x83f1), "expected ('cclear'"),
            (encoded("lc", 1, 8, 30), encoded("lc", 1, 64, 30), "expected ('lc'"),
            (encoded("lc", 2, 168, 31), encoded("lc", 2, 128, 31), "expected ('lc'"),
            (encoded("cclear", 0, 0xfb3d), encoded("cclear", 0, 0x7b3d), "expected ('cclear'"),
            (encoded("cclear", 0, 0xfb7f), encoded("cclear", 0, 0xfb3d), "expected ('cclear'"),
    ):
        ensure(switch.data.count(old) == 1, "ambiguous storage mutation")
        _refuse(partial(check, switch.data.replace(old, new)), reason)
    client = next(s for s in sections if s.name == ".storage.client")
    for old, new, reason in (
            (encoded("lc", 5, 8, 2), encoded("lc", 5, 0, 2), "expected ('lc'"),
            (encoded("sc", 1, 32, 5), encoded("sc", 1, 40, 5), "expected ('sc'"),
            (encoded("lc", 2, 40, 2), encoded("lc", 2, 32, 2), "expected ('lc'"),
    ):
        code = client.data.replace(old, new, 1)
        ensure(code != client.data, "missing client control")
        changed = tuple(replace(s, data=code) if s is client else s for s in sections)
        _refuse(partial(roster_wiring.storage_sites, changed, tohost=layout.tohost, binding=binding), reason)
    ensure(check(switch.data) == sites, "changed storage grant witnesses after controls")


def _kernel() -> None:
    root = TOOLS.parent
    timer = boot_handoff.timer_windows(root)
    bitmap = kernel_target.revocation_window(root, lifecycle_target.DATA_BASE)
    storage = roster_target._STORAGE_BASE
    tohost = 0x81200000
    boundary = 1 << 18

    def generate(kernel: str, supervisor: str) -> str:
        return roster_target._adapter(kernel, supervisor, timer, bitmap, boundary, storage, tohost)

    # Only the kernel adapter runs through the instruction reader. No C behavior is assumed.
    calls = {i.args[0] for i in asm.Assembler(generate("", "")).items if i.text == "call"}
    def stubs(prefix: str) -> str:
        return "".join(f"{name.removeprefix(prefix)}:\n    ebreak\n" for name in sorted(calls)
                       if name.startswith(prefix))

    def check(source: str) -> list[dict[str, int | str | bool]]:
        adapter = asm.Assembler(source, "probe", text_base=lifecycle_target.TEXT_BASE,
                                data_base=lifecycle_target.DATA_BASE,
                                externals={supervisor_manifest.SYMBOL: lifecycle_target.IMAGE_MANIFEST_BASE})
        (text, data), _, _ = adapter.assemble(record_sites=True)
        return scalar_wiring.roster_sites(root, adapter, bytes(text.data), bytes(data.data), storage,
                                          boundary=boundary, tohost=tohost)

    original = generate(stubs("k_"), stubs("s_"))
    expected = check(original)
    ensure([site["slot"] for site in expected if site["phase"] == "supervisor"]
           == ["c2", "c10", "c11", "c12", "mepcc"], "unexpected supervisor grant population")
    for old, new, reason in (
            ("li x12, 0x100000001", "li x12, 1", "initial epoch"),
            ("li x7, 0x777", "li x7, 0", "owned seed"),
            ("j lifecycle_dispatch_setup", "j lifecycle_restore", "expected ('cjal'"),
            ("bne x5, x6, lifecycle_fault_entry", "beq x5, x6, lifecycle_fault_entry", "expected ('bne'"),
            ("bnez x5, lifecycle_finish_check", "bnez x5, lifecycle_service_dispatch", "expected ('bne'"),
            ("beq x10, x5, lifecycle_retire_clear", "beq x10, x5, lifecycle_acknowledge", "expected ('beq'"),
            ("bne x5, x6, lifecycle_not_done", "bne x5, x6, lifecycle_finish_check", "expected ('bne'"),
            (f"li x6, {boundary}", f"li x6, {boundary - 1}", "padded boundary"),
            ("li x3, 10", "li x3, 0", "fault failure"),
            (f"li x5, {tohost}", f"li x5, {tohost + 8}", "roster HTIF"),
            ("j lifecycle_halt", "j lifecycle_control_pass", "expected ('cjal'"),
            (f"li x5, {storage}", f"li x5, {storage + 4}", "storage switcher"),
            ("sc c20, 96(c31)", "sc c18, 96(c31)", "expected ('sc'"),
            ("sc cnull, 96(c31)\n    lc c1", "sc c20, 96(c31)\n    lc c1", "expected ('sc'"),
            ("lc c1, 0(c31)\n    sc cnull, 0(c31)", "lc c1, 0(c31)\n    sc c1, 0(c31)", "expected ('sc'"),
            ("sc cnull, 96(c31)\n    sc cnull, 0(c31)", "sc cnull, 96(c31)\n    sc c18, 0(c31)", "expected ('sc'"),
            ("cclear 0, 0xffbf", "cclear 0, 0xffbd", "expected ('cclear'"),
            ("cclear 0, 0xfffd", "cclear 0, 0xfff9", "expected ('cclear'"),
            ("cjr c20", "cjr c1", "expected ('cjalr'"),
    ):
        altered = kernel_target.replace_once(original, old, new)
        _refuse(partial(check, altered), reason)


def cases() -> list[Case]:
    return [Case("all installed product bytes and cross-stage observations", _installed),
            Case("storage grants, domain selection and cleanup", _storage),
            Case("timer adapter and transfer to the storage switcher", _kernel)]
