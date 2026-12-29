# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Assemble the frozen purecap dialect.

Resolve text/data layout to a fixed point, expand pseudoinstructions,
encode 32-bit words via dialect.py and emit fixed ELF64 via image.py.
"""

import operator
import re
import struct
import sys
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Final, Literal, cast

from . import dialect, image
from .dialect import AsmError

# Expanded instruction ready for encoding: a mnemonic in the selected dialect and its
# integer operands in source order.
type Instr = tuple[str, list[int]]

# Lexed expression token: `(group_name, text)`.
type Token = tuple[str, str]

# Default 16-byte-aligned base addresses for `.text` and `.data`.
TEXT_BASE = 0x8000_0000
DATA_BASE = 0x8000_8000

CANONICAL_BITS: Final = 32
MASK64 = (1 << 64) - 1
_WORD = struct.Struct("<I")

_NAME = r"[A-Za-z_.$][A-Za-z_.$0-9]*"
LABEL_RE: Final = re.compile(rf"({_NAME})\s*:")

# Data directives and their byte widths.
_DATA_WIDTHS: Final[dict[str, int]] = {".byte": 1, ".half": 2, ".word": 4, ".dword": 8}

_TOKEN = re.compile(
    rf"""
    (?P<hex>0[xX][0-9a-fA-F_]+)
  | (?P<bin>0[bB][01_]+)
  | (?P<dec>\d[\d_]*)
  | (?P<char>'(?:\\.|[^'])')
  | (?P<name>{_NAME})
  | (?P<op><<|>>|[-+*/%&|^~()])
  | (?P<space>\s+)
""",
    re.VERBOSE,
)

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


@dataclass(frozen=True, slots=True)
class Site:
    """Emitted 32-bit instruction site record for link-map and freeze-contract joins.

    `site_id` is `<unit_stem>#<ordinal:05d>` in emission order. `word` is the encoded
    32-bit instruction at `address` and `source` is the 1-based assembly line number.
    """

    site_id: str
    address: int
    opcode: str
    word: int
    source: int
    section: str

    def __post_init__(self) -> None:
        if type(self.word) is not int or not 0 <= self.word < 1 << CANONICAL_BITS:
            raise ValueError("instruction site word must be an unsigned 32-bit integer")


@dataclass(slots=True)
class AssemblyItem:
    """One parsed assembly item and its current position in the layout."""

    kind: Literal["insn", "data", "align", "space", "label", "equ"]
    line: int
    section: str
    text: str = ""
    args: list[str] = field(default_factory=list)
    address: int = 0
    size: int = 0
    payload: bytes | None = None


class Assembler:
    """Lay out a source unit using one explicit instruction table."""

    def __init__(
        self,
        source: str,
        name: str = "<source>",
        *,
        isa: dialect.Dialect,
        text_base: int = TEXT_BASE,
        data_base: int = DATA_BASE,
        externals: Mapping[str, int] | None = None,
        section_limit: int | None = None,
    ) -> None:
        """Parse `source` for unit `name` with the given section bases and imported `externals`."""
        if section_limit is not None and (type(section_limit) is not int or section_limit <= 0):
            raise ValueError("section limit must be a positive integer")
        for base in (text_base, data_base):
            if type(base) is not int or not 0 <= base <= MASK64:
                raise ValueError("section bases must be unsigned 64-bit integers")
        self.isa = isa
        self.global_symbols: set[str] = set()
        self.sites: list[Site] = []
        self.constants: dict[str, tuple[int, str]] = {}
        self.name = name
        self._stem = Path(name).stem
        self.text_base = text_base
        self.data_base = data_base
        self.section_limit = section_limit
        self.externals = dict(externals) if externals is not None else {}
        self.items: list[AssemblyItem] = []
        self.symbols: dict[str, int] = {}
        self.symbol_section: dict[str, str] = {}
        self.constant_lines: dict[str, list[int]] = {}
        self.constant_values: dict[int, int] = {}
        self.section = ".text"
        # Layout can provisionally use zero for unresolved forward references.
        # Final encoding requires every symbol to resolve.
        self.strict = False
        self._parse(source)

    # -- parsing ------------------------------------------------------------

    def _parse(self, source: str) -> None:
        for lineno, raw in enumerate(source.splitlines(), 1):
            try:
                self._parse_line(raw, lineno)
            except ValueError as error:
                raise self._error(lineno, str(error)) from None

    def _parse_line(self, raw: str, lineno: int) -> None:
        text = without_comment(raw).strip()
        while label := LABEL_RE.match(text):
            if label[1] == ".":
                raise self._error(lineno, "cannot redefine the location counter")
            self.items.append(AssemblyItem("label", lineno, self.section, text=label[1]))
            text = text[label.end() :].strip()
        if not text:
            return
        parts = text.split(maxsplit=1)
        head = parts[0].lower()
        args = split_operands(parts[1]) if len(parts) == 2 else []
        if head.startswith("."):
            self._directive(head, args, lineno)
        else:
            self.items.append(AssemblyItem("insn", lineno, self.section, text=head, args=args))

    def _directive(self, name: str, args: list[str], lineno: int) -> None:
        if name in (".text", ".data"):
            if args:
                raise self._error(lineno, f"{name} takes no operands")
            self.section = name
        elif name == ".section":
            if not args:
                raise self._error(lineno, ".section takes a section name")
            if args[0] not in (".text", ".data"):
                raise self._error(lineno, f"no section {args[0]}: the image has .text and .data")
            self.section = args[0]
        elif name in (".globl", ".global"):
            if not args or any(not re.fullmatch(_NAME, s) or s == "." for s in args):
                raise self._error(lineno, f"{name} takes one or more symbol names")
            self.global_symbols.update(args)
        elif name in (".type", ".size"):
            pass
        elif name in (".equ", ".set"):
            if len(args) != 2 or not re.fullmatch(_NAME, args[0]) or args[0] == ".":
                raise self._error(lineno, f"{name} takes a name and a value")
            self.constant_lines.setdefault(args[0], []).append(lineno)
            self.items.append(
                AssemblyItem("equ", lineno, self.section, text=args[0], args=args[1:])
            )
        elif name in _DATA_WIDTHS:
            if not args:
                raise self._error(lineno, f"{name} takes at least one value")
            width = _DATA_WIDTHS[name]
            self.items.append(
                AssemblyItem(
                    "data", lineno, self.section, text=name, args=args, size=width * len(args)
                )
            )
        elif name in (".ascii", ".asciz", ".string"):
            if not args:
                raise self._error(lineno, f"{name} takes at least one string")
            # Terminate each argument separately. `.asciz "a", "b"` emits `a\0b\0`.
            tail = b"" if name == ".ascii" else b"\0"
            blob = b"".join(_string(a, lineno, self) + tail for a in args)
            self.items.append(
                AssemblyItem("data", lineno, self.section, text=name, payload=blob, size=len(blob))
            )
        elif name in (".space", ".zero"):
            if len(args) != 1:
                raise self._error(lineno, f"{name} takes a size and no fill value")
            self.items.append(AssemblyItem("space", lineno, self.section, args=args))
        elif name in (".align", ".p2align", ".balign"):
            if not args:
                raise self._error(lineno, f"{name} takes a boundary")
            if len(args) != 1:
                raise self._error(
                    lineno, f"{name} takes only a boundary; explicit fill is unsupported"
                )
            self.items.append(AssemblyItem("align", lineno, self.section, text=name, args=args))
        else:
            raise self._error(lineno, f"no directive {name}")

    def _error(self, lineno: int, message: str) -> AsmError:
        return AsmError(message, source=self.name, line=lineno)

    # -- layout -------------------------------------------------------------

    def assemble(
        self, *, record_sites: bool = True
    ) -> tuple[list[image.Section], dict[str, tuple[str, int]], int]:
        """Iterate layout before encoding because symbol-valued li can change width.

        Set `record_sites=False` to omit the per-instruction source map.
        """
        self.sites = []
        self.constants = {}
        definitions: dict[str, AssemblyItem] = {}
        assignments: dict[int, AssemblyItem] = {}
        for item in self.items:
            if item.kind not in ("label", "equ"):
                continue
            if item.text in self.externals:
                raise self._error(
                    item.line,
                    f"{item.text} is imported from another unit and cannot be defined here",
                )
            first = definitions.get(item.text)
            if first is not None and (first.kind == "label" or item.kind == "label"):
                raise self._error(
                    item.line, f"duplicate symbol {item.text} (first defined on line {first.line})"
                )
            definitions[item.text] = item
            if item.kind == "equ":
                assignments[item.line] = item

        constants = self._ordered_constants(assignments) if assignments else []
        self.strict = False
        for iteration in range(8):
            previous = self.symbols.copy(), [item.address for item in constants]
            self._evaluate_constants(constants)
            self._layout(first=iteration == 0)
            if previous == (self.symbols, [item.address for item in constants]):
                break
        else:
            raise AsmError("layout did not settle in eight rounds", source=self.name)

        self.strict = True
        self._evaluate_constants(constants)
        ends = self._layout()
        # The settled layout gives exact sizes. Leave space and data padding zeroed.
        text = image.Section(
            ".text", self.text_base, bytearray(ends[".text"] - self.text_base), executable=True
        )
        data = image.Section(
            ".data", self.data_base, bytearray(ends[".data"] - self.data_base), writable=True
        )
        sections = {".text": text, ".data": data}
        sites: list[Site] | None = [] if record_sites else None

        for item in self.items:
            if item.kind in ("insn", "align", "data"):
                self._encode_item(item, sections[item.section], sites)

        # Publish the source map and assignments only after every item encoded.
        if sites is not None:
            self.sites = sites
        self.constants = {name: (value, "") for name, value in self.externals.items()}
        # Publish in source order so the last assignment wins, regardless of dependencies.
        for item in assignments.values():
            self.constants[item.text] = self.constant_values[item.line], item.section
        symbols = {name: (self.symbol_section[name], value) for name, value in self.symbols.items()}
        entry = self.symbols.get("_start", self.text_base)
        return [text, data], symbols, entry

    def _constant_line(self, name: str, use_line: int) -> int | None:
        """Bind a use to its preceding assignment, or the first forward definition."""
        lines = self.constant_lines.get(name)
        if lines is None:
            return None
        return lines[max(0, bisect_left(lines, use_line) - 1)]

    def _ordered_constants(self, definitions: dict[int, AssemblyItem]) -> list[AssemblyItem]:
        order = TopologicalSorter[int]()
        for line, item in definitions.items():
            dependencies = [
                self._constant_line(name, line)
                for kind, name in _tokenize(item.args[0], self, line)
                if kind == "name"
            ]
            order.add(line, *(dependency for dependency in dependencies if dependency is not None))
        try:
            return [definitions[line] for line in order.static_order()]
        except CycleError as error:
            cycle = cast("list[int]", error.args[1])
            names = " -> ".join(definitions[line].text for line in cycle)
            raise self._error(cycle[0], f"cyclic constant definition: {names}") from None

    def _evaluate_constants(self, definitions: list[AssemblyItem]) -> None:
        for item in definitions:
            self.constant_values[item.line] = self._eval(item.args[0], item, item.address)

    def _layout(self, *, first: bool = False) -> dict[str, int]:
        """Place each item and return the end address of each section."""
        bases = {".text": self.text_base, ".data": self.data_base}
        cursor = bases.copy()
        for item in self.items:
            here = cursor[item.section]
            item.address = here
            if item.kind == "label":
                self.symbols[item.text] = here
                self.symbol_section[item.text] = item.section
            elif item.kind == "insn" and (first or item.text in PSEUDO_INSTRUCTIONS):
                # Check operand syntax on the first pass. Only pseudo-instructions
                # can change width as labels move. Encoding resolves all operands again.
                item.size = 4 * len(self._expand(item, here))
            elif item.kind == "space":
                item.size = self._eval(item.args[0], item, here)
            elif item.kind == "align":
                boundary = self._eval(item.args[0], item, here)
                if item.text != ".balign":
                    if (
                        self.section_limit is not None
                        and not 0 <= boundary < self.section_limit.bit_length()
                    ):
                        raise self._error(
                            item.line, "alignment exponent exceeds the bounded section size"
                        )
                    if not 0 <= boundary < 64:
                        raise self._error(item.line, "invalid alignment exponent")
                    boundary = 1 << boundary
                if boundary <= 0:
                    raise self._error(item.line, "alignment must be positive")
                item.size = (-here) % boundary
            end = here + item.size
            size = end - bases[item.section]
            if self.section_limit is not None and (item.size < 0 or size > self.section_limit):
                raise self._error(item.line, "assembly exceeds the bounded section size")
            if item.size < 0:
                raise self._error(item.line, "negative item size")
            if here > MASK64 or end > 1 << 64:
                raise self._error(item.line, "section exceeds the 64-bit address space")
            if size > sys.maxsize:
                raise self._error(item.line, "section exceeds the host buffer size limit")
            cursor[item.section] = end
        return cursor

    def _record(
        self, sites: list[Site], item: AssemblyItem, address: int, opcode: str, word: int
    ) -> None:
        sites.append(
            Site(
                f"{self._stem}#{len(sites):05d}",
                address,
                opcode,
                word,
                item.line,
                item.section,
            )
        )

    def _encode_word(self, item: AssemblyItem, mnemonic: str, operands: list[int], pc: int) -> int:
        try:
            return self.isa.encode(mnemonic, operands, pc)
        except AsmError as error:
            raise self._error(item.line, f"{item.text}: {error}") from None

    def _encode_item(
        self, item: AssemblyItem, section: image.Section, sites: list[Site] | None
    ) -> None:
        out = section.data
        offset = item.address - section.addr
        if item.kind == "align":
            if item.section != ".text" or not item.size:
                return
            if item.address % 4 or item.size % 4:
                raise self._error(item.line, "executable alignment needs whole 32-bit instructions")
            word = self._encode_word(item, "addi", [0, 0, 0], item.address)
            if sites is not None:
                for address in range(item.address, item.address + item.size, 4):
                    self._record(sites, item, address, "addi", word)
            memoryview(out)[offset : offset + item.size] = _WORD.pack(word) * (item.size // 4)
            return
        if item.kind == "data":
            if item.payload is not None:
                out[offset : offset + item.size] = item.payload
                return
            width = _DATA_WIDTHS[item.text]
            mask = (1 << (8 * width)) - 1
            for i, arg in enumerate(item.args):
                value = self._eval(arg, item, item.address + i * width)
                out[offset : offset + width] = (value & mask).to_bytes(width, "little")
                offset += width
            return
        pc = item.address
        instructions = self._expand(item, pc)
        if 4 * len(instructions) != item.size:
            raise self._error(item.line, f"{item.text} changed size after layout")
        for mnemonic, operands in instructions:
            word = self._encode_word(item, mnemonic, operands, pc)
            _WORD.pack_into(out, pc - section.addr, word)
            if sites is not None:
                self._record(sites, item, pc, mnemonic, word)
            pc += 4

    # -- instructions -------------------------------------------------------

    def _expand(self, item: AssemblyItem, pc: int) -> list[Instr]:
        """One source instruction as the sequence of encodable ones it is."""
        name = item.text
        if name in PSEUDO_INSTRUCTIONS:
            return PSEUDO_INSTRUCTIONS[name](self, item, pc)
        if name not in self.isa.table:
            raise self._error(item.line, f"no instruction {name}")
        return [(name, self._operands(name, item, pc))]

    def _operands(self, name: str, item: AssemblyItem, pc: int) -> list[int]:
        wanted = self.isa.signature(name)
        given = item.args
        # Supply an empty operand for an omitted trailing vector mask.
        if wanted and wanted[-1] == "vm" and len(given) == len(wanted) - 1:
            given = [*given, ""]
        if len(given) != len(wanted):
            raise self._error(item.line, f"{name} takes {len(wanted)} operands, given {len(given)}")
        out: list[int] = []
        for spec, text in zip(wanted, given, strict=True):
            out += self._operand(spec, text, item, pc)
        return out

    def _operand(self, spec: str, text: str, item: AssemblyItem, pc: int) -> list[int]:
        text = text.strip()
        if spec == "reg":
            return [self._register(text, item)]
        if spec == "vreg":
            key = text.lower()
            if key not in dialect.VREGISTERS:
                raise self._error(item.line, f"no vector register {text}")
            return [dialect.VREGISTERS[key]]
        if spec == "vm":
            # The vm bit is set for unmasked instructions and cleared for v0.t.
            if not text:
                return [1]
            if text.lower() != "v0.t":
                raise self._error(item.line, f"the vector mask is spelled v0.t, given {text!r}")
            return [0]
        if spec in ("imm", "sym"):
            return [self._eval(text, item, pc)]
        if spec == "v0":
            # Assembly spells out v0. Its encoding bit is fixed.
            if text.lower() != "v0":
                raise self._error(
                    item.line, f"{item.text} takes the mask register spelled v0, given {text!r}"
                )
            return []
        if spec == "csr":
            key = text.lower()
            return [dialect.CSRS[key]] if key in dialect.CSRS else [self._eval(text, item, pc)]
        if spec == "scr":
            key = text.lower()
            if key not in dialect.SCRS:
                raise self._error(item.line, f"no special capability register {text}")
            return [dialect.SCRS[key]]
        if spec == "index":
            # Omitted scale in cs1[rs2 << scale] encodes the unscaled case.
            match = re.fullmatch(
                r"([A-Za-z_.$0-9]+)\s*\[\s*([A-Za-z_.$0-9]+)\s*"
                r"(?:<<\s*(.+?)\s*)?\]",
                text,
            )
            if not match:
                raise self._error(item.line, f"{item.text} takes cs1[rs2 << scale], given {text!r}")
            scale = match.group(3)
            return [
                self._register(match.group(1), item),
                self._register(match.group(2), item),
                self._eval(scale, item, pc) if scale else 0,
            ]
        if spec in ("mem", "mem0"):
            match = re.fullmatch(r"(.*?)\(\s*([A-Za-z_.$0-9]+)\s*\)", text)
            if match:
                offset = match.group(1).strip()
                base = self._register(match.group(2), item)
            else:
                offset, base = "", self._register(text, item)
            if spec == "mem0":
                if offset:
                    raise self._error(item.line, f"{item.text} takes no displacement")
                return [base]
            return [self._eval(offset, item, pc) if offset else 0, base]
        raise AssertionError(f"no operand kind {spec}")

    def _register(self, text: str, item: AssemblyItem) -> int:
        key = text.strip().lower()
        if key not in dialect.REGISTERS:
            raise self._error(item.line, f"no register {text}")
        return dialect.REGISTERS[key]

    # -- expressions --------------------------------------------------------

    def _eval(self, text: str, item: AssemblyItem, here: int) -> int:
        tokens = _tokenize(text, self, item.line)
        try:
            value, rest = _expr(tokens, 0, self, item, here)
        except RecursionError:
            raise self._error(item.line, "expression nested too deeply") from None
        if rest != len(tokens):
            raise self._error(item.line, f"trailing input in {text!r}")
        return value

    def value_of(self, name: str, item: AssemblyItem, here: int) -> int:
        if name == ".":
            return here
        if name in self.symbols:
            return self.symbols[name]
        if name in self.externals:
            return self.externals[name]
        definition = self._constant_line(name, item.line)
        if definition is not None:
            return self.constant_values[definition]
        if self.strict:
            raise self._error(item.line, f"no symbol {name}")
        return 0


# ---------------------------------------------------------------------------
# Precedence levels for constant and address expressions.

_BINARY_OPERATORS: dict[str, tuple[int, Callable[[int, int], int]]] = {
    "|": (1, operator.or_),
    "^": (2, operator.xor),
    "&": (3, operator.and_),
    "<<": (4, operator.lshift),
    ">>": (4, operator.rshift),
    "+": (5, operator.add),
    "-": (5, operator.sub),
    "*": (6, operator.mul),
    "/": (6, operator.floordiv),
    "%": (6, operator.mod),
}
_BOUNDED_EXPRESSION_BITS: Final = 128


def _tokenize(text: str, asm: Assembler, line: int) -> list[Token]:
    tokens: list[Token] = []
    at = 0
    while at < len(text):
        match = _TOKEN.match(text, at)
        if not match:
            raise asm._error(line, f"cannot read {text[at:]!r}")
        at = match.end()
        kind = match.lastgroup
        if kind is None:
            # Catch a new lexer alternative without a named group at its source.
            raise asm._error(line, f"the lexer matched {match.group()!r} in no named group")
        if kind != "space":
            tokens.append((kind, match.group()))
    return tokens


def _atom(
    tokens: list[Token], at: int, asm: Assembler, item: AssemblyItem, here: int
) -> tuple[int, int]:
    if at >= len(tokens):
        raise asm._error(item.line, "expression ended early")
    kind, text = tokens[at]
    if kind in ("hex", "bin", "dec"):
        # Use decimal explicitly for leading zeros. int validates digit separators.
        try:
            return int(text, 10 if kind == "dec" else 0), at + 1
        except ValueError:
            raise asm._error(item.line, f"invalid integer literal {text!r}") from None
    if kind == "char":
        return ord(_unescape(text[1:-1])), at + 1
    if kind == "name":
        return asm.value_of(text, item, here), at + 1
    if text == "(":
        value, at = _expr(tokens, at + 1, asm, item, here)
        if at >= len(tokens) or tokens[at][1] != ")":
            raise asm._error(item.line, "unbalanced parenthesis")
        return value, at + 1
    if text == "-":
        value, at = _atom(tokens, at + 1, asm, item, here)
        return -value, at
    if text == "~":
        value, at = _atom(tokens, at + 1, asm, item, here)
        return ~value, at
    if text == "+":
        return _atom(tokens, at + 1, asm, item, here)
    raise asm._error(item.line, f"cannot read {text!r} here")


def _expr(
    tokens: list[Token],
    at: int,
    asm: Assembler,
    item: AssemblyItem,
    here: int,
    min_precedence: int = 1,
) -> tuple[int, int]:
    left, at = _atom(tokens, at, asm, item, here)
    bounded = asm.section_limit is not None
    if bounded and left.bit_length() > _BOUNDED_EXPRESSION_BITS:
        raise asm._error(item.line, "constant exceeds the bounded expression width")
    while at < len(tokens):
        operator_text = tokens[at][1]
        operation = _BINARY_OPERATORS.get(operator_text)
        if operation is None or operation[0] < min_precedence:
            break
        precedence, apply = operation
        right, at = _expr(tokens, at + 1, asm, item, here, precedence + 1)
        if bounded and operator_text == "<<" and right > _BOUNDED_EXPRESSION_BITS:
            raise asm._error(item.line, "left shift exceeds the bounded expression width")
        try:
            left = apply(left, right)
        except (ValueError, ArithmeticError) as error:
            if asm.strict:
                raise asm._error(item.line, f"invalid constant expression: {error}") from None
            # Layout may provisionally read zero for a forward label.
            left = 0
        if bounded and left.bit_length() > _BOUNDED_EXPRESSION_BITS:
            raise asm._error(item.line, "constant exceeds the bounded expression width")
    return left, at


def _unquoted(text: str) -> Iterator[tuple[int, str]]:
    """Yield only characters outside string and character literals."""
    quote = ""
    escaped = False
    for at, char in enumerate(text):
        if quote:
            if char == quote and not escaped:
                quote = ""
            escaped = char == "\\" and not escaped
        elif char in "\"'":
            quote = char
        else:
            yield at, char
    if quote:
        raise ValueError("unterminated quoted literal")


def without_comment(text: str) -> str:
    """Discard line comments, preserving quoted strings and character constants."""
    if '"' not in text and "'" not in text:
        return text.partition("#")[0].partition("//")[0]
    for at, char in _unquoted(text):
        if char == "#" or text.startswith("//", at):
            return text[:at]
    return text


def split_operands(text: str) -> list[str]:
    """Split on commas outside parentheses and outside quotes."""
    if not text.strip():
        return []
    if '"' not in text and "'" not in text and "(" not in text and ")" not in text:
        fields = text.split(",")
    else:
        fields = _operand_groups(text)
    out = [field.strip() for field in fields]
    if not all(out):
        raise ValueError("missing operand")
    return out


def _operand_groups(text: str) -> Iterator[str]:
    depth = start = 0
    for at, char in _unquoted(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced parenthesis")
        elif char == "," and depth == 0:
            yield text[start:at]
            start = at + 1
    if depth:
        raise ValueError("unbalanced parenthesis")
    yield text[start:]


def _unescape(text: str) -> str:
    out, at = "", 0
    while at < len(text):
        if text[at] == "\\" and at + 1 < len(text):
            out += _ESCAPES.get(text[at + 1], text[at + 1])
            at += 2
        else:
            out += text[at]
            at += 1
    return out


def _string(text: str, line: int, asm: Assembler) -> bytes:
    if not re.fullmatch(r'"(?:[^"\\]|\\.)*+"', text):
        raise asm._error(line, f"expected a quoted string, got {text!r}")
    return _unescape(text[1:-1]).encode()


# ---------------------------------------------------------------------------
# Pseudo-instructions


type PseudoInstructionExpander = Callable[[Assembler, AssemblyItem, int], list[Instr]]


def _sign_extend_low_12_bits(value: int) -> int:
    return ((value & 0xFFF) ^ 0x800) - 0x800


def materialize_immediate(rd: int, value: int, out: list[Instr]) -> None:
    """Append a `lui`/`addiw`/`slli`/`addi` sequence materializing 64-bit `value` into `rd`."""
    value = ((value & MASK64) ^ (1 << 63)) - (1 << 63)  # to signed 64
    if -(1 << 31) <= value < (1 << 31):
        hi20 = ((value + 0x800) >> 12) & 0xFFFFF
        lo12 = _sign_extend_low_12_bits(value)
        if hi20:
            # The model expects a signed 20-bit immediate for lui.
            out.append(("lui", [rd, hi20 - (1 << 20) if hi20 >> 19 else hi20]))
        if lo12 or not hi20:
            out.append(("addiw", [rd, rd if hi20 else 0, lo12]))
        return
    lo12 = _sign_extend_low_12_bits(value)
    high = ((value + 0x800) & MASK64) >> 12
    trailing = (high & -high).bit_length() - 1
    shift = 12 + trailing
    high >>= trailing
    high = (high ^ (1 << (63 - shift))) - (1 << (63 - shift))  # sign-extend
    materialize_immediate(rd, high, out)
    out.append(("slli", [rd, rd, shift]))
    if lo12:
        out.append(("addi", [rd, rd, lo12]))


def _expand_li(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    if len(item.args) != 2:
        raise asm._error(item.line, "li takes a register and a value")
    rd = asm._register(item.args[0], item)
    out: list[Instr] = []
    materialize_immediate(rd, asm._eval(item.args[1], item, pc), out)
    return out


def _expand_la(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    """Expand `la cd, symbol` into PC-relative `auipcc` + `cincoffsetimm`."""
    if len(item.args) != 2:
        raise asm._error(item.line, "la takes a register and a symbol")
    cd = asm._register(item.args[0], item)
    delta = asm._eval(item.args[1], item, pc) - pc
    hi20 = (delta + 0x800) >> 12
    # A forward label can be zero during layout. Check the settled displacement
    # before encoding to avoid silently dropping high address bits.
    if asm.strict and not -(1 << 19) <= hi20 < 1 << 19:
        raise asm._error(item.line, "la target outside PC-relative range")
    return [("auipcc", [cd, hi20]), ("cincoffsetimm", [cd, cd, _sign_extend_low_12_bits(delta)])]


def _require_operand_count(asm: Assembler, item: AssemblyItem, count: int) -> None:
    if len(item.args) != count:
        raise asm._error(item.line, f"{item.text} takes {count} operands, given {len(item.args)}")


def _expand_nop(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 0)
    return [("addi", [0, 0, 0])]


def _expand_mv(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [("addi", [asm._register(item.args[0], item), asm._register(item.args[1], item), 0])]


def _expand_not(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [("xori", [asm._register(item.args[0], item), asm._register(item.args[1], item), -1])]


def _expand_neg(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [("sub", [asm._register(item.args[0], item), 0, asm._register(item.args[1], item)])]


def _expand_seqz(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [("sltiu", [asm._register(item.args[0], item), asm._register(item.args[1], item), 1])]


def _expand_snez(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [("sltu", [asm._register(item.args[0], item), 0, asm._register(item.args[1], item)])]


# Ordering-set bits used by fence. A bare fence encodes iorw, iorw.
_FENCE_BITS = {"i": 8, "o": 4, "r": 2, "w": 1}


def _fence_set(asm: Assembler, item: AssemblyItem, text: str) -> int:
    ordering = text.strip().lower()
    if not ordering:
        return 0b1111
    if all(c in _FENCE_BITS for c in ordering):
        return sum(_FENCE_BITS[c] for c in set(ordering))
    return asm._eval(text, item, item.address)


def _expand_fence(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    if len(item.args) not in (0, 2):
        raise asm._error(item.line, "fence takes two ordering sets, or none")
    pred, succ = [*item.args, "", ""][:2]
    return [("fence", [_fence_set(asm, item, pred), _fence_set(asm, item, succ)])]


def _branch_zero(mnemonic: str, *, swap: bool) -> PseudoInstructionExpander:
    def build(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
        _require_operand_count(asm, item, 2)
        reg = asm._register(item.args[0], item)
        target = asm._eval(item.args[1], item, pc)
        operands = [0, reg, target] if swap else [reg, 0, target]
        return [(mnemonic, operands)]

    return build


def _branch_swapped(mnemonic: str) -> PseudoInstructionExpander:
    def build(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
        _require_operand_count(asm, item, 3)
        return [
            (
                mnemonic,
                [
                    asm._register(item.args[1], item),
                    asm._register(item.args[0], item),
                    asm._eval(item.args[2], item, pc),
                ],
            )
        ]

    return build


def _expand_csrr(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [
        (
            "csrrs",
            [asm._register(item.args[0], item), *asm._operand("csr", item.args[1], item, pc), 0],
        )
    ]


def _expand_csrw(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 2)
    return [
        (
            "csrrw",
            [0, *asm._operand("csr", item.args[0], item, pc), asm._register(item.args[1], item)],
        )
    ]


def _expand_j(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 1)
    return [("cjal", [0, asm._eval(item.args[0], item, pc)])]


def _expand_call(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    _require_operand_count(asm, item, 1)
    return [("cjal", [1, asm._eval(item.args[0], item, pc)])]


def _expand_ret(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    """Jump through the backward-edge sentry without writing a link register."""
    _require_operand_count(asm, item, 0)
    return [("cjalr", [0, 1, 0])]


def _expand_cjr(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    """Use cjr alongside cjal and cjalr. This dialect has only the capability jump."""
    _require_operand_count(asm, item, 1)
    return [("cjalr", [0, asm._register(item.args[0], item), 0])]


PSEUDO_INSTRUCTIONS: Final[dict[str, PseudoInstructionExpander]] = {
    "nop": _expand_nop,
    "mv": _expand_mv,
    "not": _expand_not,
    "neg": _expand_neg,
    "seqz": _expand_seqz,
    "snez": _expand_snez,
    "li": _expand_li,
    "la": _expand_la,
    "fence": _expand_fence,
    "csrr": _expand_csrr,
    "csrw": _expand_csrw,
    "j": _expand_j,
    "call": _expand_call,
    "ret": _expand_ret,
    "cjr": _expand_cjr,
    "beqz": _branch_zero("beq", swap=False),
    "bnez": _branch_zero("bne", swap=False),
    "blez": _branch_zero("bge", swap=True),
    "bgez": _branch_zero("bge", swap=False),
    "bltz": _branch_zero("blt", swap=False),
    "bgtz": _branch_zero("blt", swap=True),
    "bgt": _branch_swapped("blt"),
    "ble": _branch_swapped("bge"),
    "bgtu": _branch_swapped("bltu"),
    "bleu": _branch_swapped("bgeu"),
}


def assemble_file(
    source: Path,
    elf: Path,
    sites: list[Site] | None = None,
    *,
    isa: dialect.Dialect,
    section_limit: int | None = None,
) -> int:
    """Write `elf`, append any requested sites and return the section byte count."""
    if elf.exists() and elf.samefile(source):
        raise ValueError("output must differ from the source")
    asm = Assembler(
        source.read_text(encoding="utf-8"), source.name, isa=isa, section_limit=section_limit
    )
    sections, symbols, entry = asm.assemble(record_sites=sites is not None)
    image.write_elf(elf, sections, symbols, entry)
    if sites is not None:
        sites += asm.sites
    return sum(len(s.data) for s in sections)
