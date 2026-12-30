# SPDX-License-Identifier: Apache-2.0
"""Read register operands in the two digest-checked Stage 0 projections."""

import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

from vos import holdfast_native_service

_SWAP: Final = {80: 44, 81: 45, 44: 80, 45: 81}
_TOKEN: Final = re.compile(r"\[[^\[\]]*\]|[()]|[^\s()]+")
# Operand positions in the frozen prefix syntax. Only explicit register
# operands and the argument list of a call contribute to its caller's span.
_OPERANDS: Final = {
    "IRFrame": "slots term", "IRSeq": "term term", "IRLoop": "bound term term",
    "IRBranch": "term term term", "IRNop": "", "IRFailExit": "nat",
    "IRValAssign": "reg term", "IRRead": "reg reg term", "IRWrite": "reg term term",
    "IRCap": "reg reg term", "IRSpillCap": "nat reg", "IRCall": "nat args reg",
    "CapNarrow": "nat bound", "CapAttenuate": "bool bool",
    "ECapBase": "reg", "ECapLen": "reg", "ECapReadPerm": "reg", "ECapWritePerm": "reg",
    "EVar": "reg", "EConst": "nat", "EBin": "binary term term", "EUn": "UNot term",
    "width_case": "reg term", "fun": "n => term", "separated": "reg reg",
    "copy_prefix": "reg term reg term term",
}
_BINARY: Final = frozenset(("BAdd", "BSub", "BMul", "BLe", "BLt", "BEq", "BAnd", "BOr", "BXor",
                          "BShiftLeft", "BShiftRight"))


type Term = tuple[str, tuple[str | Term, ...]]
_HELPERS: Final = ("scan_test", "scan_step", "copy_prefix")


def parse(body: str, *, prefix: bool = False) -> Term:
    """Read one complete term, rejecting unknown constructors and partial applications."""
    tokens: Iterator[str] = iter(_TOKEN.findall(body))

    def operand(kind: str) -> str | Term:
        if kind == "term":
            return term()
        token = next(tokens)
        if kind == "reg":
            if not token.isdecimal() and not (prefix and token in ("dst", "src")):
                raise ValueError(f"invalid projected register {token}")
        elif kind == "args":
            if not re.fullmatch(r"\[[0-9]+%nat(?:; [0-9]+%nat)*\]", token):
                raise ValueError("invalid projected call arguments")
        elif kind == "slots":
            if not re.fullmatch(r"\[Slot(?:Int|Cap)(?:; Slot(?:Int|Cap))*\]", token):
                raise ValueError("invalid projected frame slots")
        elif kind in ("nat", "bound"):
            if not (token.isdecimal() or (kind == "bound" and token in ("n", "capacity"))):
                raise ValueError("invalid projected numeric operand")
        elif kind == "binary":
            if token not in _BINARY:
                raise ValueError("unknown projected binary operation")
        elif kind == "bool":
            if token not in ("true", "false"):
                raise ValueError("invalid projected Boolean")
        elif token != kind:
            raise ValueError(f"expected {kind} in projected term")
        return token

    def term() -> Term:
        op = next(tokens)
        if op == "(":
            nested = term()
            operand(")")
            return nested
        if op in ("scan_test", "scan_step") or (prefix and op in ("n", "start", "off")):
            return op, ()
        if op not in _OPERANDS:
            raise ValueError(f"unknown projected term {op}")
        args = [operand(kind) for kind in _OPERANDS[op].split()]
        return op, tuple(args)

    try:
        result = term()
    except StopIteration as error:
        raise ValueError("incomplete projected term") from error
    if next(tokens, None) is not None:
        raise ValueError("trailing projected operands")
    return result


def definitions(projection: bytes) -> dict[str, str]:
    """Index complete declarations, including multi-line helper definitions."""
    result: dict[str, str] = {}
    for block in projection.decode("ascii").split(".\n"):
        header, marker, body = block.strip().partition(":=")
        if header.startswith("Definition "):
            label = header.split()[1]
            if not marker or label in result:
                raise ValueError(f"invalid or repeated projected definition {label}")
            result[label] = body.strip()
    return result


def frames(bodies: Mapping[str, str], client: str, names: tuple[str, ...]) -> dict[str, Term]:
    """Select the service dispatcher bodies over the earlier isolated slot probes."""
    result = {label: parse(bodies[label], prefix=label == "copy_prefix") for label in _HELPERS if label in bodies}
    for name in names:
        # ViewValid has its own frame outside the dispatch table.
        scalar = name in holdfast_native_service._SCALARS or name == "ViewValid"
        prefix = "emitted" if client == "first_slice" or scalar else "service"
        body = bodies.get(f"{prefix}_{name}", "")
        if not body.startswith("IRFrame "):
            raise ValueError(f"missing projected register frame for {name}")
        result[name] = parse(body)
    return result


def _registers(term: Term, helpers: Mapping[str, set[int]]) -> set[int]:
    op, args = term
    result: set[int] = set()
    if op in _HELPERS:
        if op not in helpers:
            raise ValueError(f"missing or recursive projected register helper {op}")
        result.update(helpers[op])
    for kind, value in zip(_OPERANDS.get(op, "").split(), args, strict=True):
        if not isinstance(value, str):
            result.update(_registers(value, helpers))
        elif kind == "args":
            result.update(int(arg.removesuffix("%nat")) for arg in value[1:-1].split("; "))
        elif kind == "reg" and value.isdecimal():
            # Formal capabilities of copy_prefix are charged at the call
            # site. Its index and loaded byte are local registers.
            result.add(int(value))
    return result


def verify(terms: Mapping[str, Term], registers: Mapping[str, Any]) -> None:
    """Compare both spans with the exact bodies selected for the frozen client."""
    helpers = {name: _registers(terms[name], {}) for name in _HELPERS if name in terms}
    if registers.keys() != terms.keys() - helpers.keys():
        raise ValueError("native register function inventory mismatch")
    for name, record in registers.items():
        used = _registers(terms[name], helpers)
        if not used:
            raise ValueError(f"empty projected register set for {name}")
        spans = [1 + max(used), 1 + max(_SWAP.get(reg, reg) for reg in used)]
        pair = record.get("register_span") if isinstance(record, dict) else None
        if not isinstance(pair, list) or pair != spans or not all(type(value) is int for value in pair):
            raise ValueError(f"projected register span mismatch for {name}")
