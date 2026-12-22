# SPDX-License-Identifier: Apache-2.0
"""Generate the scalar decoder bench's expectations from the Sail-derived dialect."""

from vos import dialect

# The available CLU operations, indexed by the independent instruction names.
_OPERATIONS: dict[str, str] = {
    "cgetperm": "GCPERM", "cgettype": "GCTYPE", "cgetbase": "GCBASE",
    "cgetlen": "GCLEN", "cgettag": "GCTAG", "cgetsealed": "GCSEALED",
    "cgetoffset": "GCOFFSET", "cgetaddr": "GCADDR", "cgettop": "GCTOP",
    "cmove": "CMV", "csealentry": "SENTRY", "csetbounds": "SCBNDS",
    "candperm": "ACPERM", "csetoffset": "SCOFFSET", "csetaddr": "SCADDR",
    "cincoffset": "CADD", "cincoffsetimm": "CADD", "csetboundsimm": "SCBNDS",
    "ctoptr": "CTOPTR", "cfromptr": "CFROMPTR", "csub": "CSUB",
    "cseqx": "SCEQ", "cseal": "CSEAL", "cunseal": "CUNSEAL",
}

# Pending register merge, CSR and memory operations must still refuse.
_PENDING = {"cmovz", "cmovn", "cspecialrw", "cloadtags", "creclaim"}


def reference() -> str:
    """Render an independent word-mask comparison for every capability ALU row."""
    population = {name for name, row in dialect.TABLE.items() if row.word & 127 == 0x5b}
    drift = population ^ (_OPERATIONS.keys() | _PENDING)
    if drift:
        raise ValueError(f"unreviewed CHERI decode population change: {sorted(drift)}")
    lines: list[str] = []
    previous = [dialect.TABLE[name] for name in _PENDING]
    for name, op in _OPERATIONS.items():
        row = dialect.TABLE[name]
        use_imm = row.signature == ("reg", "reg", "imm")
        second = row.signature == ("reg", "reg", "reg")
        layout = [(11, 7), (19, 15)]
        if use_imm or second:
            layout.append((31 if use_imm else 24, 20))
        mask = 0xffffffff
        for hi, lo in layout:
            mask ^= ((1 << (hi - lo + 1)) - 1) << lo
        if (row.guard or row.requires or row.word & ~mask or row.mask != mask
                or not (use_imm or second or row.signature == ("reg", "reg"))
                or len(row.slots) != len(layout)
                or any(slot.pieces != ((hi, lo, hi - lo, 0),)
                       for slot, (hi, lo) in zip(row.slots, layout, strict=True))):
            raise ValueError(f"unsupported capability operand layout for {name}")
        if any(((row.word ^ other.word) & row.mask & other.mask) == 0 for other in previous):
            raise ValueError(f"overlapping capability decode for {name}")
        previous.append(row)
        imm = "64'b0"
        if use_imm:
            imm = "{{52{word[31]}}, word[31:20]}" if row.slots[-1].signed else "64'(word[31:20])"
        rs2 = "word[24:20]" if second else "5'b0"
        lines += [
            f"if ((word & 32'h{row.mask:08x}) == 32'h{row.word:08x})",
            f"  return '{{1'b1, ariane_pkg::{op}, {rs2}, 1'b{int(use_imm)}, {imm}}};",
        ]
    return "\n".join(lines) + "\n"
