# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the two development clients' static calls and Stage 0 text fragments."""

from collections import Counter
from collections.abc import Mapping
from typing import Any, Final

from vos import dialect, holdfast_native_service
from vos.holdfast_native_resources import _INLINED, _MAX_SPAN, _WINDOW, _digest, _transfers

type Row = dict[str, Any]
type Routes = dict[str, list[str]]
_REVIEWED: Final = {
    "copy_service": "c9ce94f9336114379076f7fd82b0cf5300bdc0909a1dae7d57864da951c34366",
    "first_slice": "2b8bd82f6172da4aed5c367987165370b553a12f4f9761e19e3cf52d4ce5832c",
}


def _word(op: str, *args: int, pc: int = 0) -> int:
    return dialect.encode(op, list(args), pc)


def _control_frame() -> Row:
    """Use two eight-byte capabilities per control record, scrubbing both after restore."""
    saved = ((1, -16), (6, -8))
    return {
        "pushes": [_word("sc", reg, offset, 2) for reg, offset in saved],
        "pops": ([_word("lc", reg, offset, 2) for reg, offset in saved]
                 + [_word("sd", 0, offset, 2) for _, offset in saved]),
        "adjustments": [[_word("cincoffsetimm", 2, 2, size), _word("cincoffsetimm", 6, 2, -size),
                         _word("cincoffsetimm", 2, 2, -size)]
                        for size in range(16, 16 * (_MAX_SPAN + 2), 16)],
    }


def _nested() -> list[int]:
    """Resolve the nested test's two forward branches from block lengths."""
    ret = _word("cjalr", 0, 1, 0)
    inner = [_word("sc", 9, 0, 2), _word("addi", 9, 0, 0), _word("lc", 9, 0, 2), _word("sd", 0, 0, 2), ret]
    resume = [_word("cincoffsetimm", 2, 2, -48), _word("lc", 6, 40, 2), _word("lc", 1, 32, 2),
              _word("sd", 0, 32, 2), _word("sd", 0, 40, 2), ret]
    outer = [_word("sc", 1, 32, 2), _word("sc", 6, 40, 2), _word("cincoffsetimm", 6, 2, 32),
             _word("cincoffsetimm", 2, 2, 48), _word("cjal", 1, 4 * (1 + len(resume))), *resume]
    restore = [_word("cmove", 5, 9), _word("lc", 8, 0, 2), _word("ld", 9, 16, 2), _word("sd", 0, 0, 2),
               _word("sd", 0, 16, 2), _word("cmove", 9, 5), _word("addi", 0, 0, 0)]
    return [_word("sc", 8, 0, 2), _word("sd", 9, 16, 2), _word("ld", 8, 16, 2), _word("lc", 9, 0, 2),
            _word("cjal", 1, 4 * (1 + len(restore))), *restore, *outer, *inner]


def _writer(entries: dict[str, int], calls: list[Row], ret: int) -> Row:
    """Rebuild each byte call from the frame convention and little-endian output offsets."""
    def part(address: int, *words: int) -> Row:
        return {"address": address, "words": list(words)}

    sites = [call for call in calls if call["caller"] == "WriteU32"]
    if [site["callee"] for site in sites] != ["LowByte"] * 4:
        raise ValueError("WriteU32 needs four LowByte calls")
    transfers = _transfers()
    frame = 16 * (1 + len(transfers))
    advance = [_word("cincoffsetimm", 2, 2, frame), _word("sc", 1, -16, 2), _word("sc", 6, -8, 2),
               _word("cincoffsetimm", 6, 2, -16)]
    restore = [_word("lc", 1, -16, 2), _word("lc", 6, -8, 2), _word("sd", 0, -16, 2),
               _word("sd", 0, -8, 2), _word("cincoffsetimm", 2, 2, -frame), _word("addi", 5, 14, 0)]
    leaf = part(entries["LowByte"], _word("andi", 13, 8, 255), _word("addi", 9, 13, 0), _word("addi", 14, 9, 0), ret)
    isolated = [leaf]
    entry = entries["WriteU32"]
    prefix_size = 4 * (_WINDOW + 7 + len(advance))
    linked = [leaf, part(entry, _word("cjal", 0, sites[0]["address"] - prefix_size, pc=entry))]
    for i, call in enumerate(sites):
        pc = call["address"]
        result = max(0, 32 * i - 16)
        source = _word("ld", 8, 32 * i, 6) if i else _word("ld", 8, 32, 2)
        before = [t["sc" if t["register"] == 8 else "sd"] for t in transfers]
        before.extend([source, *(_word("addi", r, 0, 0) for r in range(9, 15)), *advance])
        after = [*restore, *(t["lc" if t["register"] == 8 else "ld"] for t in transfers),
                 *(t["clear"] for t in transfers), _word("sd", 5, result, 6)]
        start = pc - prefix_size
        isolated.append(part(start, *before, call["word"], *after))
        shift = [_word("srli", 5, 10, 8 * i), _word("sd", 5, 32 * i, 6)] if i else []
        store = [_word("ld", 5, result, 6), _word("cincoffset", 7, 8, 9), _word("sb", 5, i, 7)]
        publish = pc + 4 * (1 + len(after))
        resume = publish + 4 * len(store)
        if i + 1 < len(sites):
            tail = [_word("cjal", 0, sites[i + 1]["address"] - prefix_size - 8, pc=resume)]
        else:
            tail = [_word("addi", 7, 0, 0), _word("addi", 30, 0, 0), ret]
        linked.extend([part(start - 4 * len(shift), *shift), part(start, *before), part(pc, call["word"]),
                       part(pc + 4, *after), part(publish, *store), part(resume, *tail)])
    return {"low_byte": isolated, "write_u32": linked}


def _image(client: str, routes: Routes) -> Row:
    from vos.holdfast_native_ir import _CLIENTS

    names = _CLIENTS[client][1]
    dispatch = (("ComputePacketChecksum", "CopyPacketToDst") if client == "first_slice"
                else holdfast_native_service.FUNCTIONS)
    entries = {name: 0x80010000 + 0x8000 * index for index, name in enumerate(names)}
    calls = []
    if not routes.keys() <= entries.keys():
        raise ValueError("unknown native relocation caller")
    for caller in names:
        for index, callee in enumerate(routes.get(caller, [])):
            if index >= 32 or callee not in dispatch:
                raise ValueError("invalid native relocation slot or callee")
            pc = entries[caller] + 1024 * index + 512
            target = entries[callee]
            calls.append({"caller": caller, "callee": callee, "ordinal": index, "dispatch_id": dispatch.index(callee),
                          "address": pc, "target": target, "word": _word("cjal", 1, target, pc=pc)})
    ret = _word("cjalr", 0, 1, 0)
    text = {"nested_text": _nested()} if client == "first_slice" else _writer(entries, calls, ret)
    return {"entries": entries, "calls": calls, "return_word": ret, "control_frame": _control_frame(), **text}


def _summary(client: str, routes: Routes, image: Row) -> Row:
    signature = _digest(image)
    if signature != _REVIEWED[client]:
        raise ValueError(f"unreviewed native {client} relocation layout")
    return {"relocations_sha256": signature, "static_calls": len(image["calls"]), "targets": routes}


def observe(client: str, functions: Mapping[str, Row], pipeline: Row) -> Row:
    """Order nested operands by completion in the erased source, omitting specialized projections."""
    from vos.holdfast_native_ir import _CLIENTS, _nodes

    if client not in _REVIEWED or tuple(functions) != _CLIENTS[client][1]:
        raise ValueError("native relocation function order differs")
    routes = {}
    for name, function in functions.items():
        sites = [node for node in _nodes(function["frame"])
                 if node.get("op") == "call_static" and node["callee"] not in _INLINED]
        if sites:
            routes[name] = [site["callee"] for site in sorted(sites, key=lambda node: node["span"][1])]
    expected = _image(client, routes)
    if _digest(pipeline.get("relocations")) != _digest(expected):
        raise ValueError(f"native {client} relocated instruction or target differs from erased calls")
    return _summary(client, routes, expected)


def verify(client: str, observation: object, frames: Row) -> Row:
    """Reassemble the reviewed text offline and reconcile every edge with the checked frames."""
    from vos.holdfast_native_ir import _CLIENTS

    if (client not in _REVIEWED or set(frames) != set(_CLIENTS[client][1])
            or not isinstance(observation, dict) or not isinstance(routes := observation.get("targets"), dict)):
        raise ValueError("invalid native relocation inventory")
    edges = {}
    for name, row in frames.items():
        counts = {fn: n for fn, n in row["callees"].items() if fn not in _INLINED}
        if counts:
            edges[name] = counts
    if (routes.keys() != edges.keys() or any(
        not isinstance(sites, list) or not all(isinstance(site, str) for site in sites)
        or _digest(Counter(sites)) != _digest(edges[name]) for name, sites in routes.items()
    )):
        raise ValueError("native relocation edges differ from call frames")
    expected = _summary(client, routes, _image(client, routes))
    if _digest(observation) != _digest(expected):
        raise ValueError("retained native relocation summary differs")
    return expected
