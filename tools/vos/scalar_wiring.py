# SPDX-License-Identifier: Apache-2.0
"""Reconstruct [scalar grant sites](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes).

Check the selected kernel adapter sequences in the actual ELF. The reset
roots, bounded representation, calls into C, and preservation of kernel
storage between sequences are premises. The separate dynamic observer owns
execution, effective tags, retirement and trap chronology.
"""

from pathlib import Path
from typing import NamedTuple, override

from vos import (
    asm,
    boot_handoff,
    copy_notification,
    copy_partition,
    dialect,
    encoding_sites,
    image,
    kernel_restore,
    kernel_target,
    lifecycle_target,
    scalar_client,
    supervisor_context,
    supervisor_manifest,
)


class Grant(NamedTuple):
    base: int
    length: int
    cursor: int
    mask: int
    sealed: bool = False


def _span(base: int, length: int, mask: int, *, stack: bool = False) -> Grant:
    return Grant(base, length, base + length if stack else base, mask)


class GrantReader:
    """Match decoded instructions and their literal operands at an adapter boundary."""

    def __init__(self, pc: int, words: dict[int, encoding_sites.Instruction]) -> None:
        self.pc = pc
        self.words = words
        self.stores = {address for address, (opcode, _) in words.items() if opcode == "sc"}

    def location(self) -> str:
        return f"grant at {self.pc:#x}"

    def word(self) -> encoding_sites.Instruction:
        if self.pc not in self.words:
            raise ValueError(f"{self.location()}: outside kernel adapter")
        return self.words[self.pc]

    def expect(self, opcode: str, *args: int) -> None:
        if self.word() != (opcode, args):
            raise ValueError(f"{self.location()}: expected {(opcode, args)}, found {self.word()}")
        if opcode == "sc":
            self.stores.remove(self.pc)
        self.pc += 4

    def integer(self, reg: int = 5) -> int:
        """Decode the literal without trusting the operand's source expression."""
        match self.word():
            case "lui", (rd, high) if rd == reg:
                value = high << 12
            case "addiw", (rd, 0, low) if rd == reg:
                value = low
            case _:
                raise ValueError(f"{self.location()}: expected x{reg} literal, found {self.word()}")
        self.pc += 4
        while True:
            match self.word():
                case "addiw", (rd, rs, low) if rd == rs == reg:
                    value = ((value + low + 2**31) % 2**32) - 2**31
                case "slli", (rd, rs, shift) if rd == rs == reg:
                    value <<= shift
                case "addi", (rd, rs, low) if rd == rs == reg:
                    value += low
                case _:
                    return value & asm.MASK64
            self.pc += 4

    def literal(self, reg: int, wanted: int, name: str) -> None:
        where = self.location()
        actual = self.integer(reg)
        if actual != wanted:
            raise ValueError(f"{where}: {name} expected {wanted:#x}, found {actual:#x}")


class _Wiring(GrantReader):
    """Recognize only the scalar adapter's closed instruction sequences."""

    def __init__(self, root: Path, assembler: asm.Assembler, text: bytes, *,
                 storage_entry: int | None = None) -> None:
        self.s = assembler.symbols | assembler.externals
        self.storage_entry = storage_entry
        self.image_manifest = "supervisor_manifest" in assembler.externals
        start = assembler.text_base
        self.lines = {site.address: site.source for site in assembler.sites}
        limit = (self.s["lifecycle_halt"] + 4 if storage_entry is not None
                 else self.s.get("scalar_client_dispatch_end", self.s["lifecycle_halt"]))
        words = encoding_sites.inspect_text(text[:limit - start], start, {})
        if storage_entry is None:
            entry = self.s["scalar_join_copy_entry"]
            words.update(encoding_sites.inspect_text(
                text[entry - start:self.s["scalar_join_copy_code_end"] - start], entry, {}))
        self.phase = "reset"
        self.layout = supervisor_context.layout(root)
        self.timer, self.clock = boot_handoff.timer_windows(root)
        self.bitmap, self.bit = kernel_target.revocation_window(root, self.s["grant_slots"])
        self.send, self.pending, _ = copy_notification.layout(root)
        self.sites: list[dict[str, int | str | bool]] = []
        self.private: dict[int, Grant] = {}
        super().__init__(start, words)

    @override
    def location(self) -> str:
        return (f"{self.phase} line {self.lines.get(self.pc)} "
                f"text+{self.pc - lifecycle_target.TEXT_BASE:#x}")

    def at(self, label: str) -> None:
        if self.pc != self.s[label]:
            raise ValueError(f"{self.location()}: expected boundary {label}")

    def address(self, reg: int, name: str) -> None:
        self.literal(5, self.s[name], name)
        self.expect("csetaddr", reg, 18, 5)

    def roots(self) -> None:
        self.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
        self.expect("lc", 18, 0, 31)

    def cap(self, reg: int = 20, *, code: bool = False) -> Grant:
        if code:
            match self.word():
                case "auipcc", (20, high):
                    base = self.pc + (high << 12)
                case _:
                    raise ValueError(f"{self.location()}: expected PCC derivation")
            self.pc += 4
            match self.word():
                case "cincoffsetimm", (20, 20, low):
                    base += low
                case _:
                    raise ValueError(f"{self.location()}: expected PCC displacement")
            self.pc += 4
        else:
            base = self.integer()
            self.expect("csetaddr", reg, 18, 5)
        length = self.integer()
        self.expect("csetbounds", reg, reg, 5)
        mask = self.integer()
        self.expect("candperm", reg, reg, 5)
        return _span(base, length, mask)

    def top(self, grant: Grant, reg: int) -> Grant:
        amount = self.integer()
        self.expect("cincoffset", reg, reg, 5)
        return grant._replace(cursor=grant.cursor + amount)

    def record(self, slot: str, actual: Grant, expected: Grant | None, *, register: bool = False) -> None:
        if actual != expected:
            names = {address: name for name, address in self.s.items()}
            # Entry aliases and the first compiled function can share an address.
            names[self.s["supervisor_text_base"]] = "supervisor_text_base"
            if self.storage_entry is None:
                names[self.s["scalar_join_copy_code"]] = "scalar_join_copy_code"
            else:
                names[self.storage_entry] = "storage switcher"
            names.update({self.send: "IMSIC.seteipnum", self.pending: "IMSIC.eip",
                          self.timer: "mtimecmp", self.clock: "mtime", self.bitmap: "bitmap"})
            name = names.get(actual.base, "unknown")
            raise ValueError(f"{self.location()}: {slot} installed {name} mask {actual.mask:#x}, "
                             f"base {actual.base:#x}, length {actual.length}, cursor {actual.cursor:#x}, "
                             f"sealed {actual.sealed}, expected {expected}")
        # A register-only derivation ends at the preceding permission mask.
        pc = self.pc - 4 if register else self.pc
        self.sites.append({"phase": self.phase, "slot": slot, "line": self.lines[pc],
                           "pc": pc, **actual._asdict()})

    def save(self, offset: int, actual: Grant, expected: Grant, reg: int = 20) -> None:
        self.record(f"private+{offset}", actual, expected)
        self.expect("sc", reg, offset, 31)
        self.private[offset] = actual

    def bootstrap(self) -> None:
        s = self.s
        stack = lifecycle_target.STACK
        self.expect("cmove", 18, 1)
        self.record("c31", self.cap(31), _span(s["kernel_private"], 65536, 0xfe), register=True)
        self.expect("sc", 18, 0, 31)
        self.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
        self.save(8, self.top(self.cap(2), 2), _span(s["kernel_stack"], stack, 0xfe, stack=True), 2)
        for offset, address, mask in ((16, self.timer, 7), (24, self.clock, 3), (32, self.bitmap, 7)):
            self.save(offset, self.cap(), _span(address, 8, mask))
        handler = self.cap(code=True)._replace(cursor=self.integer())
        self.expect("csetaddr", 20, 20, 5)
        self.record("mtcc", handler, Grant(s["_start"], 1 << 17, s["lifecycle_timer_entry"], 0x9cb))
        self.expect("cspecialrw", 0, dialect.SCRS["mtcc"], 20)
        entry = self.cap(code=True)
        self.expect("csealentry", 20, 20)
        self.save(88, entry._replace(sealed=True),
                  Grant(s["supervisor_text_base"], 65536, s["supervisor_entry"], 0x1cb, True))
        count = lifecycle_target.GRANTS_PER_GENERATION
        for generation, prefix in enumerate(("old", "fresh")):
            for slot in range(count):
                grant = self.cap()
                self.address(21, prefix + "_roots")
                base = s["grant_slots"] + 8 * (generation * count + slot)
                self.record(f"{prefix} root {slot}", grant, _span(base, 8, 7))
                self.expect("sc", 20, 8 * slot, 21)
        for generation, prefix in enumerate(("old", "fresh")):
            self.address(21, prefix + "_masks")
            for slot in range(count):
                self.literal(5, self.bit << (generation * count + slot), f"{prefix} mask {slot}")
                self.expect("sd", 5, 8 * slot, 21)
        self.roots()
        if self.image_manifest:
            self.address(10, "effects")
            self.record("manifest c11", self.cap(11),
                        _span(lifecycle_target.IMAGE_MANIFEST_BASE, supervisor_manifest.SLOT, 3), register=True)
            self.literal(12, 1 if self.storage_entry is None else 0x100000001, "initial epoch")
            self.expect("cjal", 1, s["k_vos_kernel_effect_init"])
            self.at("image_manifest_return")
            self.literal(3, 1, "manifest admission failure")
            self.expect("beq", 10, 0, s["lifecycle_fail"])
        else:
            self.address(10, "supervisor_manifest")
            self.expect("cjal", 1, s["k_vos_join_manifest"])
            self.roots()
        self.roots()
        for reg, name in enumerate(("effects", "lifecycle", "acknowledgment", "old_roots", "old_masks"), 10):
            self.address(reg, name)
        owned = s["lifecycle_owned_span"]
        owned_bytes = copy_partition.OWNED_BYTES if self.storage_entry is None else 64
        self.record("init c17", self.cap(17), _span(owned, owned_bytes, 7), register=True)
        self.expect("lc", 15, 32, 31)
        self.expect("lc", 16, 24, 31)
        self.expect("cjal", 1, s["k_vos_join_bind" if self.image_manifest else "k_vos_join_init"])
        self.roots()
        self.literal(3, 1, "init failure")
        self.expect("beq", 10, 0, s["lifecycle_fail"])
        if self.storage_entry is not None:
            # The probe saves a privileged continuation, with the original PCC bounds.
            self.expect("auipcc", 20, 0)
            self.literal(5, self.storage_entry, "storage switcher")
            self.expect("csetaddr", 20, 20, 5)
            self.expect("csealentry", 20, 20)
            self.expect("sc", 20, 96, 31)
            self.address(20, "lifecycle_owned_span")
            self.literal(6, owned_bytes // 8, "owned words")
            return
        self.save(96, self.cap(), _span(owned, copy_partition.OWNED_BYTES, 0xfe))
        self.save(104, self.top(self.cap(), 20),
                  _span(owned + copy_partition.STACK_OFFSET, copy_partition.STACK_BYTES, 0xfe, stack=True))
        copy = self.cap(code=True)
        self.expect("cgetbase", 5, 20)
        self.literal(6, s["scalar_join_copy_code"], "copy PCC")
        self.literal(3, 20, "copy failure")
        self.expect("bne", 5, 6, s["lifecycle_fail"])
        copy = copy._replace(cursor=self.integer())
        self.expect("csetaddr", 20, 20, 5)
        self.save(112, copy, Grant(s["scalar_join_copy_code"], copy_partition.CODE_BYTES,
                                   s["scalar_join_copy_entry"], 0x1cb))
        self.expect("sd", 0, 120, 31)
        if "client_entry" in s:
            self.phase = "client bootstrap"
            entry = self.cap(code=True)
            self.expect("csealentry", 20, 20)
            self.address(21, "service_state")
            self.record("client sentry", entry._replace(sealed=True),
                        Grant(s["client_entry"], scalar_client.TEXT, s["client_entry"], 0x1cb, True))
            self.expect("sc", 20, 80, 21)
            self.client()

    def client(self) -> None:
        """Check the call from the stopped service through private stack erasure."""
        self.phase = "client dispatch"
        s = self.s
        self.pc = s["scalar_client_dispatch"]
        self.address(20, "service_state")
        self.expect("sc", 1, 88, 20)
        self.expect("lc", 1, 80, 20)
        self.record("c2", self.top(self.cap(2), 2),
                    _span(s["client_stack"], scalar_client.STACK, 0xfe, stack=True), register=True)
        for reg, base, length, mask in (
                (10, s["client_state"], 128, 7), (11, s["client_destination"], 8, 7),
                (12, s["service_state"] + 72, 8, 3), (13, s["lifecycle_owned_span"] + 16, 32, 3)):
            self.record(f"c{reg}", self.cap(reg), _span(base, length, mask), register=True)
        self.expect("lc", 20, 96, 31)
        self.expect("fence", 3, 3)
        self.expect("lbu", 15, 0, 20)
        self.expect("lbu", 16, 1, 20)
        self.expect("lwu", 17, 4, 20)
        self.expect("lwu", 14, 8, 20)
        self.expect("fence", 3, 3)
        self.expect("cclear", 0, 0x03f9)
        self.expect("cclear", 1, 0xfffc)
        self.at("scalar_client_call")
        self.expect("cjalr", 1, 1, 0)
        self.at("scalar_client_return")
        self.expect("cclear", 0, 0xfbff)
        self.expect("cclear", 1, 0xffff)
        self.roots()
        self.expect("lc", 2, 8, 31)
        self.clear("client_stack", scalar_client.STACK, "scalar_client_scrub")
        self.address(20, "service_state")
        self.expect("lc", 1, 88, 20)
        self.expect("sc", 0, 88, 20)
        self.literal(3, 28, "client refusal")
        self.expect("beq", 10, 0, s["lifecycle_fail"])
        self.expect("cjalr", 0, 1, 0)
        self.at("scalar_client_dispatch_end")

    def trap(self) -> None:
        """Match the saved register file, including the temporary MTDC swap."""
        self.phase = "trap"
        self.pc = self.s["lifecycle_timer_entry"]
        self.at("lifecycle_trap_save_begin")
        base = self.s["saved_clear"] - self.s["kernel_private"]
        self.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 31)
        for reg in range(31):
            self.expect("sc", reg, base + 8 * reg, 31)
        self.expect("cspecialrw", 30, dialect.SCRS["mtdc"], 0)
        self.expect("sc", 30, base + 8 * 31, 31)
        self.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
        self.expect("cspecialrw", 30, dialect.SCRS["mepcc"], 0)
        self.expect("sc", 30, base + kernel_restore.ENTRY_OFFSET, 31)
        self.at("lifecycle_trap_save_end")
        self.expect("cclear", 0, 0xffff)
        self.expect("cclear", 1, 0x7fff)
        self.at("lifecycle_trap_scrub_end")
        self.roots()
        self.expect("lc", 2, 8, 31)

    def restart(self) -> None:
        self.phase = "restart"
        s = self.s
        self.pc = s["lifecycle_retire_clear"]
        self.roots()
        self.address(10, "lifecycle")
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_mask"])
        self.roots()
        self.expect("lc", 20, 32, 31)
        self.at("lifecycle_bitmap_before_publish")
        self.expect("ld", 6, 0, 20)
        self.expect("or", 6, 6, 10)
        self.address(21, "old_roots")
        self.expect("lc", 17, 0, 21)
        self.at("lifecycle_bitmap_publish")
        self.expect("sd", 6, 0, 20)
        self.expect("fence", 3, 3)
        self.at("lifecycle_bitmap_readback")
        self.expect("ld", 6, 0, 20)
        self.expect("sd", 6, 80, 31)
        for table, branch, code in (("old", "bne", 12), ("fresh", "beq", 13)):
            if table == "fresh":
                self.address(21, "fresh_roots")
            self.expect("lc", 16, 0, 21)
            self.at(f"lifecycle_{table}_root_tag")
            self.expect("cgettag", 5, 16)
            self.literal(3, code, table)
            self.expect(branch, 5, 0, s["lifecycle_fail"])
        for name in ("saved_clear", "restore_context"):
            self.clear(name, kernel_restore.CONTEXT_BYTES, "lifecycle_retire_" + name)
        self.expect("cmove", 5, 0)
        self.expect("cspecialrw", 0, dialect.SCRS["mepcc"], 5)
        if self.storage_entry is None:
            self.expect("lc", 20, 96, 31)
            self.expect("cmove", 6, 20)
            self.literal(7, copy_partition.OWNED_BYTES // 8, "private copy reset")
            self.at("scalar_join_clear_word")
            self.expect("sc", 0, 0, 6)
            self.expect("cincoffsetimm", 6, 6, 8)
            self.expect("addi", 7, 7, -1)
            self.expect("bne", 7, 0, s["scalar_join_clear_word"])
        self.expect("cmove", 17, 0)
        self.at("lifecycle_resident_observation")
        self.expect("cgettag", 11, 17)
        self.expect("sltiu", 11, 11, 1)
        self.address(10, "effects")
        self.expect("cjal", 1, s["k_vos_join_resident"])
        self.roots()
        for reg, name in ((10, "lifecycle"), (11, "effects"), (13, "fresh_roots"), (14, "fresh_masks")):
            self.address(reg, name)
        self.expect("ld", 12, 80, 31)
        self.expect("lc", 20, 24, 31)
        self.expect("ld", 15, 0, 20)
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_retire_finish"])
        self.roots()
        self.literal(3, 3, "retirement")
        self.expect("beq", 10, 0, s["lifecycle_fail"])
        self.at("lifecycle_acknowledge")
        self.address(20, "acknowledgment")
        self.expect("sd", 0, 0, 20)
        self.address(10, "lifecycle")
        self.address(11, "effects")
        self.address(12, "acknowledgment")
        self.expect("lc", 20, 24, 31)
        self.expect("ld", 13, 0, 20)
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_acknowledge"])
        self.roots()
        self.address(20, "acknowledgment")
        self.at("lifecycle_ack_publish")

    def clear(self, name: str, length: int, loop: str) -> None:
        self.address(20, name)
        self.literal(6, length // 8, name)
        self.at(loop)
        self.expect("sc", 0, 0, 20)
        self.expect("cincoffsetimm", 20, 20, 8)
        self.expect("addi", 6, 6, -1)
        self.expect("bne", 6, 0, self.s[loop])

    def init_context(self) -> None:
        self.address(19, "restore_context")
        for offset in range(0, kernel_restore.CONTEXT_BYTES, kernel_restore.SLOT_BYTES):
            self.expect("sc", 0, offset, 19)

    def grants(self, required: dict[int, Grant], end: encoding_sites.Instruction | int) -> None:
        """Account for every tag installed after the context clear, including aliases."""
        seen: set[int] = set()
        grant: Grant | None = None
        while self.pc != end and self.word() != end:
            match self.word():
                case "lc", (20, offset, 31) if offset in self.private:
                    grant = self.private[offset]
                    self.pc += 4
                    if offset == 96:
                        self.literal(5, 6, "private span data rights")
                        self.expect("candperm", 20, 20, 5)
                        grant = grant._replace(mask=grant.mask & 6)
                    elif offset == 112 and self.phase == "idle":
                        grant = grant._replace(cursor=self.integer())
                        self.expect("csetaddr", 20, 20, 5)
                case "lc", (20, 0, 31):
                    raise ValueError(f"{self.location()}: retained bootstrap root from private+0")
                case "sc", (18 | 31, offset, 19):
                    raise ValueError(f"{self.location()}: c{offset // 8} retained bootstrap root")
                case "sc", (20, offset, 19) if grant is not None and offset % 8 == 0:
                    slot = offset // 8
                    label = "mepcc" if offset == kernel_restore.ENTRY_OFFSET else f"c{slot}"
                    self.record(label, grant, None if slot in seen else required.get(slot))
                    seen.add(slot)
                    self.expect("sc", 20, offset, 19)
                case "lui" | "addiw", (5, *_):
                    grant = self.cap()
                    if grant.base == self.s["supervisor_stack"]:
                        grant = self.top(grant, 20)
                    elif self.phase == "copy" and grant.base in (self.s["service_state"] + 72, self.pending):
                        if grant != _span(grant.base, 8, 7):
                            raise ValueError(f"{self.location()}: invalid reset grant {grant}")
                        self.expect("sd", 0, 0, 20)
                        if grant.base == self.pending:
                            self.literal(5, 3, "pending read rights")
                            self.expect("candperm", 20, 20, 5)
                            grant = grant._replace(mask=grant.mask & 3)
                case _:
                    raise ValueError(f"{self.location()}: unsupported grant instruction {self.word()}")
        if missing := required.keys() - seen:
            raise ValueError(f"{self.location()}: missing {self.phase} grant c{min(missing)}")

    def dispatch(self, prefix: str) -> None:
        s = self.s
        self.expect("lc", 20, 24, 31)
        self.expect("cmove", 31, 19)
        if prefix == "lifecycle":
            self.expect("beq", 7, 0, s["lifecycle_restore"])
        self.at(prefix + "_padding_sample")
        self.expect("ld", 5, 0, 20)
        self.expect("sub", 6, 7, 5)
        self.expect("addi", 6, 6, -44)
        self.literal(3, 6 if prefix == "lifecycle" else 25, "padding failure")
        self.expect("blt", 6, 0, s["lifecycle_fail"])
        self.expect("srli", 8, 6, 1)
        self.expect("andi", 6, 6, 1)
        self.expect("beq", 6, 0, s[prefix + "_padding_even"])
        self.expect("addi", 0, 0, 0)
        self.at(prefix + "_padding_even")
        self.expect("beq", 8, 0, s[prefix + "_restore"])
        self.at(prefix + "_padding_loop")
        self.expect("addi", 8, 8, -1)
        self.expect("bne", 8, 0, s[prefix + "_padding_loop"])
        self.at(prefix + "_restore")
        self.expect("lc", 30, kernel_restore.ENTRY_OFFSET, 31)
        self.expect("cspecialrw", 0, dialect.SCRS["mepcc"], 30)
        for reg in range(1, kernel_restore.REGISTER_COUNT):
            self.expect("lc", reg, kernel_restore.SLOT_BYTES * reg, 31)
        self.expect("fence.t")
        self.expect("mret")

    def supervisor(self) -> None:
        self.phase = "supervisor"
        s = self.s
        self.pc = s["lifecycle_dispatch_setup"]
        self.expect("lc", 20, 16, 31)
        self.expect("ld", 6, 48, 31)
        self.expect("sd", 6, 0, 20)
        self.clear("supervisor_stack", lifecycle_target.STACK, "supervisor_stack_loop")
        self.clear("saved_clear", kernel_restore.CONTEXT_BYTES, "saved_clear_loop")
        self.init_context()
        self.grants({
            2: _span(s["supervisor_stack"], lifecycle_target.STACK, 0xfe, stack=True),
            10: _span(s["supervisor_manifest"], supervisor_manifest.SLOT, 3),
            11: _span(s["acknowledgment"], self.layout["ACK_BYTES"], 3),
            12: _span(s["request"], self.layout["REQ_BYTES"], 7),
            32: self.private[88],
        }, ("addiw", (6, 0, 2)))
        # Integer writes to merged x6 clear its tag on both branch paths.
        self.literal(6, 2, "policy")
        self.address(20, "acknowledgment")
        self.expect("ld", 5, 8 * self.layout["ACK_PHASE"], 20)
        self.expect("bne", 5, 0, s["lifecycle_policy_set"])
        self.literal(6, 1, "policy")
        self.at("lifecycle_policy_set")
        self.expect("sc", 6, 104, 19)
        self.expect("ld", 5, 64, 31)
        self.expect("beq", 5, 0, s["lifecycle_policy_done"])
        self.expect("sc", 0, 104, 19)
        self.at("lifecycle_policy_done")
        self.dispatch("lifecycle")

    def publish(self) -> None:
        s = self.s
        self.at("lifecycle_ack_publish")
        self.expect("fence", 3, 3)
        self.expect("sd", 10, 0, 20)
        self.expect("addi", 12, 10, 0)
        self.address(10, "lifecycle")
        self.address(11, "effects")
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_published"])
        self.roots()
        self.literal(3, 4, "publication")
        self.expect("beq", 10, 0, s["lifecycle_fail"])
        self.address(20, "request")
        self.expect("sd", 0, 0, 20)

    def copy(self) -> None:
        self.phase = "copy"
        s = self.s
        idle = s["scalar_join_idle"]
        self.pc = s["lifecycle_ack_publish"]
        self.publish()
        self.address(20, "acknowledgment")
        self.expect("ld", 5, 8 * self.layout["ACK_STATUS"], 20)
        self.expect("bne", 5, 0, idle)
        self.expect("ld", 5, 8 * self.layout["ACK_OPERATION"], 20)
        self.literal(6, self.layout["OP_START"], "start operation")
        self.expect("bne", 5, 6, idle)
        self.expect("ld", 5, 120, 31)
        self.expect("beq", 5, 0, s["scalar_join_first"])
        self.literal(6, 2, "retired phase")
        self.expect("bne", 5, 6, idle)
        # Both a first start and a restart converge on the checked epoch call.
        self.expect("ld", 5, 0, 20)
        self.literal(6, 3, "restart sequence")
        self.expect("bne", 5, 6, idle)
        self.expect("ld", 5, 8 * self.layout["ACK_EPOCH"], 20)
        self.literal(6, 2, "restart epoch")
        self.expect("bne", 5, 6, idle)
        self.literal(5, 3, "restart phase")
        self.expect("cjal", 0, s["scalar_join_mark"])
        self.at("scalar_join_first")
        self.expect("ld", 5, 0, 20)
        self.literal(6, 1, "initial sequence")
        self.expect("bne", 5, 6, idle)
        self.expect("ld", 5, 8 * self.layout["ACK_EPOCH"], 20)
        self.expect("bne", 5, 6, idle)
        self.literal(5, 1, "initial phase")
        self.at("scalar_join_mark")
        self.expect("sd", 5, 120, 31)
        for call, code in (("dispatchable", 23), ("epoch", 24)):
            self.roots()
            self.address(10, "effects")
            self.expect("cjal", 1, s["k_vos_join_" + call])
            self.roots()
            if call == "epoch":
                self.literal(5, 0xffffffff, "epoch limit")
            self.literal(3, code, call)
            if call == "epoch":
                self.expect("bltu", 5, 10, s["lifecycle_fail"])
            self.expect("beq", 10, 0, s["lifecycle_fail"])
        self.init_context()
        self.expect("sd", 10, 88, 19)
        self.grants({
            2: self.private[104],
            10: _span(s["lifecycle_owned_span"], copy_partition.OWNED_BYTES, 6),
            12: _span(s["service_state"] + 64, 8, 3),
            13: _span(s["service_state"] + 72, 8, 7),
            14: _span(self.send, 8, 7),
            15: _span(self.pending, 8, 3),
            32: self.private[112],
        }, ("cjal", (0, s["scalar_join_install"])))
        self.expect("cjal", 0, s["scalar_join_install"])
        self.at("scalar_join_idle")
        self.phase = "idle"
        self.init_context()
        # The idle path retains only its dedicated entry within copy text.
        idle_pcc = self.private[112]._replace(cursor=s["scalar_join_copy_idle"])
        self.grants({32: idle_pcc}, s["scalar_join_install"])
        self.at("scalar_join_install")
        self.phase = "copy dispatch"
        self.address(20, "service_state")
        self.literal(5, 1, "copy active")
        self.expect("sd", 5, 0, 20)
        self.clear("saved_clear", kernel_restore.CONTEXT_BYTES, "scalar_join_abandon_supervisor")
        self.expect("ld", 7, 48, 31)
        self.integer(6)
        self.expect("add", 7, 7, 6)
        self.expect("sd", 7, 56, 31)
        self.integer(6)
        self.expect("add", 6, 7, 6)
        self.expect("sd", 6, 48, 31)
        self.expect("lc", 20, 16, 31)
        self.expect("sd", 6, 0, 20)
        self.dispatch("scalar_join")
        self.pc = s["scalar_join_copy_entry"]
        self.expect("cspecialrw", 5, dialect.SCRS["pcc"], 0)
        self.expect("cgetbase", 6, 5)
        self.literal(7, s["scalar_join_copy_code"], "copy base")
        self.expect("bne", 6, 7, s["vos_copy_partition_failed_fault"])
        self.expect("cjal", 0, s["vos_copy_partition_entry"])
        self.at("scalar_join_copy_idle")
        self.expect("wfi")
        self.expect("cjal", 0, s["scalar_join_copy_idle"])
        self.at("scalar_join_copy_code_end")

    def first_release(self) -> None:
        """Seed the exact owned span and branch past the trap handler to a fresh restore."""
        self.phase = "first release"
        self.literal(7, 0x777, "owned seed")
        self.at("seed_owned")
        self.expect("sd", 7, 0, 20)
        self.expect("cincoffsetimm", 20, 20, 8)
        self.expect("addi", 6, 6, -1)
        self.expect("bne", 6, 0, self.s["seed_owned"])
        self.expect("lc", 20, 24, 31)
        self.expect("ld", 6, 0, 20)
        self.literal(7, lifecycle_target.SLOT, "first slot")
        self.expect("add", 6, 6, 7)
        self.expect("sd", 6, 48, 31)
        self.literal(5, 1, "initial release")
        self.expect("sd", 5, 40, 31)
        self.expect("sd", 0, 64, 31)
        self.literal(7, 0, "skip initial padding")
        self.expect("cjal", 0, self.s["lifecycle_dispatch_setup"])
        self.at("lifecycle_timer_entry")

    def request(self) -> None:
        """Distinguish a fault, final dispatch, retirement, start and ordinary acknowledgment."""
        self.phase = "request"
        s = self.s
        self.expect("csrrs", 5, dialect.CSRS["mcause"], 0)
        self.literal(6, 0x8000000000000007, "timer interrupt")
        self.expect("bne", 5, 6, s["lifecycle_fault_entry"])
        self.expect("ld", 5, 64, 31)
        self.expect("bne", 5, 0, s["lifecycle_finish_check"])
        self.roots()
        for reg, name in enumerate(("lifecycle", "effects", "request"), 10):
            self.address(reg, name)
        self.expect("lc", 20, 24, 31)
        self.expect("ld", 13, 0, 20)
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_prepare"])
        self.roots()
        self.literal(5, 2, "retire decision")
        self.expect("beq", 10, 5, s["lifecycle_retire_clear"])
        self.literal(5, 3, "start decision")
        self.expect("beq", 10, 5, s["lifecycle_start"])
        self.expect("cjal", 0, s["lifecycle_acknowledge"])
        self.at("lifecycle_start")
        self.roots()
        self.address(10, "lifecycle")
        self.address(11, "effects")
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_start_finish"])
        self.roots()
        self.literal(3, 2, "start failure")
        self.expect("beq", 10, 0, s["lifecycle_fail"])
        self.expect("cjal", 0, s["lifecycle_acknowledge"])
        self.at("lifecycle_retire_clear")

    def next_release(self, boundary: int) -> None:
        """Require successful publication before advancing the release or enabling storage."""
        self.phase = "next release"
        s = self.s
        self.publish()
        self.address(20, "acknowledgment")
        self.expect("ld", 5, 0, 20)
        self.literal(6, 3, "restart sequence")
        self.expect("bne", 5, 6, s["lifecycle_not_done"])
        self.literal(5, 1, "final visit")
        self.expect("sd", 5, 64, 31)
        self.at("lifecycle_not_done")
        self.expect("ld", 5, 40, 31)
        self.expect("addi", 5, 5, 1)
        self.expect("sd", 5, 40, 31)
        self.literal(6, 12, "visit limit")
        self.literal(3, 5, "visit failure")
        self.expect("bltu", 6, 5, s["lifecycle_fail"])
        self.expect("ld", 7, 48, 31)
        self.literal(6, boundary, "padded boundary")
        self.expect("add", 7, 7, 6)
        self.expect("sd", 7, 56, 31)
        self.literal(6, lifecycle_target.SLOT, "next slot")
        self.expect("add", 6, 7, 6)
        self.expect("sd", 6, 48, 31)
        self.at("lifecycle_dispatch_setup")

    def storage(self) -> None:
        """Check the dispatch decision and the transfer to the protected storage adapter."""
        self.phase = "storage dispatch"
        self.at("lifecycle_finish_check")
        for name, code in (("outcome", 7), ("dispatchable", 8)):
            self.roots()
            self.address(10, "effects")
            if name == "outcome":
                self.address(11, "lifecycle")
            self.expect("cjal", 1, self.s["k_vos_join_" + name])
            self.roots()
            self.literal(3, code, name)
            self.expect("beq", 10, 0, self.s["lifecycle_fail"])
        self.at("lifecycle_service_dispatch")
        self.expect("lc", 20, 96, 31)
        self.expect("sc", 0, 96, 31)
        self.expect("lc", 1, 0, 31)
        self.expect("sc", 0, 0, 31)
        self.expect("cmove", 5, 0)
        self.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
        self.expect("cclear", 0, 0xfffd)
        self.expect("cclear", 1, 0xffef)
        self.at("roster_enter_storage")
        self.expect("cjalr", 0, 20, 0)

    def terminal(self, tohost: int) -> None:
        """The no-link transfer has no continuation. Faults must reach the failed HTIF exit."""
        self.phase = "terminal"
        s = self.s
        self.expect("cjal", 0, s["lifecycle_control_pass"])
        self.at("lifecycle_fault_entry")
        self.address(10, "request")
        self.expect("cjal", 1, s["k_vos_kernel_lifecycle_fault"])
        self.roots()
        self.literal(3, 10, "fault failure")
        self.expect("cjal", 0, s["lifecycle_fail"])
        self.at("lifecycle_control_pass")
        self.literal(3, 0, "control success")
        self.at("lifecycle_fail")
        self.roots()
        self.expect("slli", 6, 3, 1)
        self.expect("ori", 6, 6, 1)
        self.literal(5, tohost, "roster HTIF")
        self.expect("csetaddr", 20, 18, 5)
        self.literal(5, 8, "HTIF extent")
        self.expect("csetbounds", 20, 20, 5)
        self.literal(5, 6, "HTIF mask")
        self.expect("candperm", 20, 20, 5)
        self.expect("sc", 0, 96, 31)
        self.expect("sc", 0, 0, 31)
        self.expect("cmove", 5, 0)
        self.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
        self.expect("cclear", 0, 0xffbf)
        self.expect("cclear", 1, 0xffef)
        self.expect("sd", 6, 0, 20)
        self.at("lifecycle_halt")
        self.expect("cjal", 0, self.pc)
        if self.pc != max(self.words) + 4:
            raise ValueError("unexpected instructions after kernel halt")

    def complete(self) -> None:
        if self.stores:
            self.phase = "adapter"
            self.pc = min(self.stores)
            raise ValueError(f"{self.location()}: unaccounted capability store {self.word()}")

    def placement(self, data: bytes) -> None:
        """Keep role expectations separate even when a changed layout reassembles."""
        s = self.s
        private = s["kernel_private"]
        if (private % 65536 or s["kernel_private_end"] != private + 65536
                or s["saved_clear"] != private + 128
                or s["restore_context"] != private + 512):
            raise ValueError("invalid kernel storage and trap save offsets")
        size = lifecycle_target.GRANTS_PER_GENERATION * 8
        windows = [
            ("grant_slots", 2 * size), ("kernel_private", 128),
            ("saved_clear", kernel_restore.CONTEXT_BYTES), ("restore_context", kernel_restore.CONTEXT_BYTES),
            ("service_state", 256), ("old_roots", size), ("fresh_roots", size),
            ("old_masks", size), ("fresh_masks", size), ("tohost", 8),
            ("effects", 8192), ("lifecycle", 512), ("kernel_stack", lifecycle_target.STACK),
            ("request", self.layout["REQ_BYTES"]), ("acknowledgment", self.layout["ACK_BYTES"]),
            *([] if self.image_manifest else [("supervisor_manifest", supervisor_manifest.SLOT)]),
            ("supervisor_stack", lifecycle_target.STACK),
            ("lifecycle_owned_span", copy_partition.OWNED_BYTES if self.storage_entry is None else 64)]
        if "client_entry" in s:
            if (not self.image_manifest or "scalar_visit_clock" not in s or s["client_entry"] % scalar_client.TEXT
                    or s["client_entry"] < s["scalar_join_copy_code"] + copy_partition.CODE_BYTES
                    or not s["client_entry"] <= s["client_vos_client_visit"] < s["client_end"]
                    <= s["client_entry"] + scalar_client.TEXT):
                raise ValueError("misplaced scalar recovery client")
            windows += [("client_stack", scalar_client.STACK), ("client_state", 128),
                        ("client_destination", 8)]
        top = lifecycle_target.DATA_BASE
        for name, length in windows:
            start = s[name]
            if (start < top or start % 8 or (name == "request" and start < private + 65536)
                    or (name == "kernel_stack" and start + length > private + 65536)):
                raise ValueError(f"overlapping or misplaced scalar object {name}")
            top = start + length
            offset = start - lifecycle_target.DATA_BASE
            if offset + length > len(data) or any(data[offset:offset + length]):
                raise ValueError(f"expected complete zero-filled scalar object {name}")
        if (s["_start"] != lifecycle_target.TEXT_BASE or s["kernel_text_end"] != s["_start"] + (1 << 17)
                or s["supervisor_text_base"] != s["kernel_text_end"]
                or s["supervisor_entry"] != s["supervisor_text_base"]
                or s["supervisor_text_end"] != s["supervisor_entry"] + 65536):
            raise ValueError("invalid scalar entry placement")
        if self.storage_entry is not None:
            if not self.image_manifest or s["supervisor_manifest"] != lifecycle_target.IMAGE_MANIFEST_BASE:
                raise ValueError("misplaced installed scalar manifest")
            return
        if (s["scalar_join_copy_code"] != s["supervisor_text_end"]
                or not s["scalar_join_copy_code"] <= s["vos_copy_partition_entry"]
                < s["vos_copy_partition_failed_fault"] < s["scalar_join_copy_entry"]
                < s["scalar_join_copy_idle"] < s["scalar_join_copy_code_end"]
                <= s["scalar_join_copy_code"] + copy_partition.CODE_BYTES):
            raise ValueError("invalid scalar entry placement")


def assemble(source: str, manifest: bytes | None = None, *, record_sites: bool = False) -> tuple[asm.Assembler, bytes]:
    """Assemble the complete scalar image at its independently selected placement."""
    base = lifecycle_target.IMAGE_MANIFEST_BASE
    imports = {supervisor_manifest.SYMBOL: base} if manifest is not None else {}
    assembler = asm.Assembler(source, text_base=lifecycle_target.TEXT_BASE,
                              data_base=lifecycle_target.DATA_BASE, externals=imports)
    sections, symbols, entry = assembler.assemble(record_sites=record_sites)
    if manifest is not None:
        if not 0 < len(manifest) <= supervisor_manifest.SLOT:
            raise ValueError("invalid scalar manifest extent")
        payload = bytearray(manifest.ljust(supervisor_manifest.SLOT, b"\0"))
        sections.append(image.Section(supervisor_manifest.SECTION, base, payload))
        symbols[supervisor_manifest.SYMBOL] = supervisor_manifest.SECTION, base
    return assembler, image.elf_bytes(sections, symbols, entry)


def verify(root: Path, source: str, elf: bytes, *, manifest: bytes | None = None) -> list[dict[str, int | str | bool]]:
    """Check the normal scalar image and return its grant-site witnesses."""
    assembler, rebuilt = assemble(source, manifest, record_sites=True)
    if rebuilt != elf:
        raise ValueError("scalar wiring source does not reproduce installed ELF")
    loads = image.read_fixed_loads(elf)
    if manifest is not None:
        policy, data, text = loads.segments
        if (policy.address != lifecycle_target.IMAGE_MANIFEST_BASE or policy.flags != image.PF_R
                or policy.data != manifest.ljust(supervisor_manifest.SLOT, b"\0")):
            raise ValueError("unexpected read-only scalar manifest load")
    else:
        data, text = loads.segments
    if (loads.entry != lifecycle_target.TEXT_BASE or text.address != loads.entry
            or data.address != lifecycle_target.DATA_BASE or data.flags != image.PF_R | image.PF_W
            or text.flags != image.PF_R | image.PF_X):
        raise ValueError("unexpected scalar image permissions or placement")
    try:
        wiring = _Wiring(root, assembler, text.data)
        wiring.placement(data.data)
        wiring.bootstrap()
        wiring.trap()
        wiring.restart()
        wiring.supervisor()
        wiring.copy()
        wiring.complete()
    except KeyError as error:
        raise ValueError(f"missing scalar wiring input {error}") from error
    return wiring.sites


def roster_sites(root: Path, assembler: asm.Assembler, text: bytes, data: bytes,
                 storage_entry: int, *, boundary: int, tohost: int) -> list[dict[str, int | str | bool]]:
    """Read the joined adapter in physical order, checking every edge between grant sequences."""
    try:
        wiring = _Wiring(root, assembler, text, storage_entry=storage_entry)
        wiring.placement(data)
        wiring.bootstrap()
        wiring.first_release()
        wiring.trap()
        wiring.request()
        wiring.restart()
        wiring.next_release(boundary)
        wiring.supervisor()
        wiring.storage()
        wiring.terminal(tohost)
        wiring.complete()
    except KeyError as error:
        raise ValueError(f"missing installed scalar wiring input {error}") from error
    return wiring.sites
