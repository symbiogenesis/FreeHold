# SPDX-License-Identifier: Apache-2.0
"""Q34d yield-point placement, strip-mining, sink lowering, and cost checking.

Executable reference pass and verifier matching [YieldBound.v](../../proofs/YieldBound.v)
and [ElasticDomain.v](../../proofs/ElasticDomain.v) (`R-07-037h`, `R-05-102`,
`R-11-015`, `TAL-014`).
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import Enum
from graphlib import CycleError, TopologicalSorter


class YieldBoundError(ValueError):
    """A CFG, loop transformation, sink lowering, or cost check failed admission."""


class CostFacetSchema(Enum):
    """Pinned TAL cost-facet schema (`TAL-014`)."""

    SCALAR_REACTION = "scalar_reaction"
    TRIPLE_REACTION = "triple_reaction"


def _require_nat(value: int, field: str, *, positive: bool = False) -> int:
    if type(value) is not int or value < int(positive):
        kind = "positive" if positive else "nonnegative"
        raise YieldBoundError(f"{field}: {kind} integer required")
    return value


def _require_bool(value: bool, field: str) -> bool:
    if type(value) is not bool:
        raise YieldBoundError(f"{field}: boolean required")
    return value


def _require_name(value: str, field: str) -> str:
    if type(value) is not str or not value.strip():
        raise YieldBoundError(f"{field}: nonempty identifier required")
    return value


@dataclass(frozen=True)
class BasicBlock:
    """One basic block in a function's control-flow graph (`ElasticDomain.Cfg`)."""

    id: str
    cost: int
    is_entry: bool = False
    is_exit: bool = False
    is_poll: bool = False
    is_real_yield: bool = False
    is_sink: bool = False
    is_recursive_entry: bool = False


@dataclass(frozen=True)
class CfgEdge:
    """Directed CFG edge, optionally marked as a loop back-edge or switch-requested."""

    source: str
    target: str
    is_back_edge: bool = False
    is_switch_requested: bool = False


@dataclass(frozen=True)
class Cfg:
    """Finite control-flow graph corresponding to `ElasticDomain.Cfg`."""

    name: str
    blocks: tuple[BasicBlock, ...]
    edges: tuple[CfgEdge, ...]

    def block_map(self) -> dict[str, BasicBlock]:
        return {b.id: b for b in self.blocks}

    def entry_block(self) -> BasicBlock:
        entries = [b for b in self.blocks if b.is_entry]
        if len(entries) != 1:
            raise YieldBoundError(f"{self.name}: exactly one entry block required")
        return entries[0]

    def outgoing(self, block_id: str) -> tuple[CfgEdge, ...]:
        return tuple(e for e in self.edges if e.source == block_id)


@dataclass(frozen=True)
class LoopTransformSpec:
    """Strip-mining parameters for one natural loop."""

    header: str
    body_blocks: tuple[str, ...]
    back_edge_source: str
    factor: int
    poll_cost: int | None = None


@dataclass(frozen=True)
class StripMineReport:
    """Admissibility and poll-overhead comparison for a strip-mined loop."""

    factor: int
    unmodified_reaction_cost: int
    strip_mined_reaction_cost: int
    unmodified_polls: int
    strip_mined_polls: int
    unmodified_poll_overhead: int
    strip_mined_poll_overhead: int
    overhead_saved: int
    admitted: bool


@dataclass(frozen=True)
class FnCostTriple:
    """Per-function compositional reaction-cost summary (`YieldBound.FnCostTriple`)."""

    entry_to_first_poll: int
    poll_to_poll: int
    last_poll_to_exit: int
    has_internal_poll: bool

    @property
    def full_cost(self) -> int:
        if self.has_internal_poll:
            raise YieldBoundError("full_cost applies only when has_internal_poll is False")
        return self.entry_to_first_poll


@dataclass(frozen=True)
class CallSite:
    """A call site inside a caller CFG between `pre_block` and `post_block`."""

    caller_fn: str
    pre_block: str
    post_block: str
    callee_fn: str
    is_recursive: bool = False


@dataclass(frozen=True)
class ProgramFunction:
    """Function CFG together with its outgoing call sites."""

    name: str
    cfg: Cfg
    calls: tuple[CallSite, ...] = ()


@dataclass(frozen=True)
class ReactionPath:
    """A concrete poll-free reaction path and its cost."""

    start: str
    inner: tuple[str, ...]
    end: str | None
    is_exit: bool
    cost: int


@dataclass(frozen=True)
class YieldBoundVerdict:
    """Whole-program Q34d verification outcome."""

    admitted: bool
    yield_bound: int
    call_interval: int
    call_bound: int
    max_reaction_cost: int
    triples: dict[str, FnCostTriple]
    errors: tuple[str, ...]


@dataclass(frozen=True)
class Tal014ExpressivenessResult:
    """TAL-014 cost-facet expressiveness verdict for a function/call profile."""

    schema: CostFacetSchema
    expressible: bool
    version_bump_required: bool
    reason: str


def validate_cfg(cfg: Cfg) -> dict[str, BasicBlock]:
    """Validate structural invariants of `cfg` and return its block map."""
    _require_name(cfg.name, "cfg.name")
    if not cfg.blocks:
        raise YieldBoundError(f"{cfg.name}: CFG has no blocks")
    blocks: dict[str, BasicBlock] = {}
    entries = 0
    for blk in cfg.blocks:
        _require_name(blk.id, "block.id")
        if blk.id in blocks:
            raise YieldBoundError(f"{cfg.name}: duplicate block {blk.id}")
        _require_nat(blk.cost, f"{cfg.name}.{blk.id}.cost")
        for flag_name, flag in (
            ("is_entry", blk.is_entry),
            ("is_exit", blk.is_exit),
            ("is_poll", blk.is_poll),
            ("is_real_yield", blk.is_real_yield),
            ("is_sink", blk.is_sink),
            ("is_recursive_entry", blk.is_recursive_entry),
        ):
            _require_bool(flag, f"{cfg.name}.{blk.id}.{flag_name}")
        if blk.is_real_yield and not blk.is_poll:
            raise YieldBoundError(f"{cfg.name}.{blk.id}: real yield must be a poll site")
        if blk.is_entry:
            entries += 1
        blocks[blk.id] = blk
    if entries != 1:
        raise YieldBoundError(f"{cfg.name}: expected 1 entry block, found {entries}")
    seen_edges: set[tuple[str, str]] = set()
    for edge in cfg.edges:
        if edge.source not in blocks or edge.target not in blocks:
            raise YieldBoundError(
                f"{cfg.name}: edge {edge.source}->{edge.target} names unknown block"
            )
        _require_bool(edge.is_back_edge, "edge.is_back_edge")
        _require_bool(edge.is_switch_requested, "edge.is_switch_requested")
        key = (edge.source, edge.target)
        if key in seen_edges:
            raise YieldBoundError(f"{cfg.name}: duplicate edge {edge.source}->{edge.target}")
        seen_edges.add(key)
    return blocks


def place_polls(cfg: Cfg) -> Cfg:
    """Place poll sites on every loop back-edge target and every recursive-call entry."""
    validate_cfg(cfg)
    back_targets = {e.target for e in cfg.edges if e.is_back_edge}
    new_blocks = tuple(
        replace(
            blk,
            is_poll=blk.is_poll or (blk.id in back_targets) or blk.is_recursive_entry,
        )
        for blk in cfg.blocks
    )
    return replace(cfg, blocks=new_blocks)


def _ceil_div(numerator: int, denominator: int) -> int:
    return (numerator + denominator - 1) // denominator if numerator > 0 else 0


def strip_mine_loop(
    cfg: Cfg,
    loop: LoopTransformSpec,
    yield_bound: int,
    iterations: int = 10,
) -> tuple[Cfg, StripMineReport]:
    """Strip-mine one loop by factor `k >= 1` and enforce `k * body + poll <= yield_bound`."""
    blocks = validate_cfg(cfg)
    _require_nat(yield_bound, "yield_bound")
    _require_nat(iterations, "iterations")
    factor = _require_nat(loop.factor, "strip_mine.factor", positive=True)
    if loop.header not in blocks:
        raise YieldBoundError(f"{cfg.name}: unknown loop header {loop.header}")
    if not loop.body_blocks:
        raise YieldBoundError(f"{cfg.name}: strip-mine loop requires nonempty body_blocks")
    if loop.back_edge_source not in loop.body_blocks:
        raise YieldBoundError(
            f"{cfg.name}: back_edge_source {loop.back_edge_source} must be in body_blocks"
        )
    if not any(
        e.source == loop.back_edge_source and e.target == loop.header and e.is_back_edge
        for e in cfg.edges
    ):
        raise YieldBoundError(
            f"{cfg.name}: missing back-edge {loop.back_edge_source}->{loop.header}"
        )
    body_set = set(loop.body_blocks)
    if len(body_set) != len(loop.body_blocks):
        raise YieldBoundError(f"{cfg.name}: duplicate block in body_blocks")
    for bid in loop.body_blocks:
        if bid not in blocks:
            raise YieldBoundError(f"{cfg.name}: unknown loop body block {bid}")
        if bid == loop.header:
            raise YieldBoundError(f"{cfg.name}: header {bid} cannot appear in body_blocks")
        if blocks[bid].is_poll:
            raise YieldBoundError(f"{cfg.name}: body block {bid} already carries a poll")

    header_blk = blocks[loop.header]
    poll_cost = header_blk.cost if loop.poll_cost is None else _require_nat(
        loop.poll_cost, "strip_mine.poll_cost"
    )
    body_cost = sum(blocks[bid].cost for bid in loop.body_blocks)
    unmodified_reaction = poll_cost + body_cost
    strip_mined_reaction = poll_cost + factor * body_cost
    unmod_polls = iterations
    strip_polls = _ceil_div(iterations, factor)
    unmod_overhead = unmod_polls * poll_cost
    strip_overhead = strip_polls * poll_cost
    admitted = strip_mined_reaction <= yield_bound
    report = StripMineReport(
        factor=factor,
        unmodified_reaction_cost=unmodified_reaction,
        strip_mined_reaction_cost=strip_mined_reaction,
        unmodified_polls=unmod_polls,
        strip_mined_polls=strip_polls,
        unmodified_poll_overhead=unmod_overhead,
        strip_mined_poll_overhead=strip_overhead,
        overhead_saved=unmod_overhead - strip_overhead,
        admitted=admitted,
    )
    if not admitted:
        raise YieldBoundError(
            f"{cfg.name}: strip-mined loop reaction {strip_mined_reaction} exceeds "
            f"yield_bound {yield_bound}"
        )

    # Collapse the unrolled body into its single loop-body block (retaining header ->
    # first_body ... -> back_edge_source -> header with cost scaled by `factor`).
    anchor = loop.body_blocks[0]
    new_blocks: list[BasicBlock] = []
    for blk in cfg.blocks:
        if blk.id == loop.header:
            new_blocks.append(replace(blk, is_poll=True, cost=poll_cost))
        elif blk.id == anchor:
            new_blocks.append(replace(blk, cost=factor * body_cost))
        elif blk.id in body_set:
            new_blocks.append(replace(blk, cost=0))
        else:
            new_blocks.append(blk)
    return replace(cfg, blocks=tuple(new_blocks)), report


def lower_sink_before_yield(cfg: Cfg, yield_block_cost: int = 1) -> Cfg:
    """Lower every `switch-requested` sink so it enters a real yield before resuming."""
    blocks = validate_cfg(cfg)
    _require_nat(yield_block_cost, "yield_block_cost")
    existing_ids = set(blocks.keys())
    sink_targets = {e.target for e in cfg.edges if e.is_switch_requested}
    for blk in cfg.blocks:
        if blk.is_sink:
            sink_targets.add(blk.id)

    updated_blocks: dict[str, BasicBlock] = dict(blocks)
    added_blocks: list[BasicBlock] = []
    new_edges: list[CfgEdge] = list(cfg.edges)

    for sink_id in sorted(sink_targets):
        sink_blk = updated_blocks[sink_id]
        updated_blocks[sink_id] = replace(
            sink_blk, is_sink=True, is_poll=False, is_real_yield=False, is_exit=False
        )
        outgoing = [e for e in new_edges if e.source == sink_id]
        if (
            len(outgoing) == 1
            and updated_blocks[outgoing[0].target].is_poll
            and updated_blocks[outgoing[0].target].is_real_yield
        ):
            continue

        yield_id = f"{sink_id}__yield"
        while yield_id in existing_ids:
            yield_id += "_"
        existing_ids.add(yield_id)

        resume_targets = [e.target for e in outgoing]
        if not resume_targets:
            resume_targets = [
                e.source for e in cfg.edges if e.target == sink_id and e.is_switch_requested
            ]
        new_edges = [e for e in new_edges if e.source != sink_id]
        new_edges.append(CfgEdge(sink_id, yield_id, is_back_edge=False))
        added_blocks.append(
            BasicBlock(
                id=yield_id,
                cost=yield_block_cost,
                is_exit=not resume_targets,
                is_poll=True,
                is_real_yield=True,
            )
        )
        for resume in resume_targets:
            was_back = any(
                e.source == sink_id and e.target == resume and e.is_back_edge
                for e in outgoing
            )
            new_edges.append(CfgEdge(yield_id, resume, is_back_edge=was_back))

    final_blocks = tuple(updated_blocks[b.id] for b in cfg.blocks) + tuple(added_blocks)
    return replace(cfg, blocks=final_blocks, edges=tuple(new_edges))


def verify_polls(cfg: Cfg) -> list[str]:
    """Check `PollsEveryBackEdge` and `PollsEveryRecursiveEntry`."""
    blocks = validate_cfg(cfg)
    errors = [
        f"{cfg.name}: back-edge {edge.source}->{edge.target} target lacks poll site"
        for edge in cfg.edges
        if edge.is_back_edge and not blocks[edge.target].is_poll
    ]
    errors.extend(
        f"{cfg.name}: recursive-call entry {blk.id} lacks poll site"
        for blk in cfg.blocks
        if blk.is_recursive_entry and not blk.is_poll
    )
    return errors


def verify_sinks(cfg: Cfg) -> list[str]:
    """Check `SinksYieldWithinOneReaction` and `switch-requested` sink invariants."""
    blocks = validate_cfg(cfg)
    errors = [
        f"{cfg.name}: switch-requested edge {edge.source}->{edge.target} "
        "does not enter a marked sink block"
        for edge in cfg.edges
        if edge.is_switch_requested and not blocks[edge.target].is_sink
    ]

    successors = _successors(cfg)
    for blk in cfg.blocks:
        if not blk.is_sink:
            continue
        pending = [blk.id]
        visited: set[str] = set()
        paths: TopologicalSorter[str] = TopologicalSorter()
        while pending:
            cur = pending.pop()
            if cur in visited:
                continue
            visited.add(cur)
            current = blocks[cur]
            if current.is_poll:
                if not current.is_real_yield:
                    errors.append(
                        f"{cfg.name}: sink {blk.id} reaches tentative poll {cur} without real yield"
                    )
                continue
            if current.is_exit or not successors[cur]:
                errors.append(f"{cfg.name}: sink {blk.id} stops at {cur} without yielding")
            paths.add(cur, *successors[cur])
            pending.extend(successors[cur])
        try:
            paths.prepare()
        except CycleError:
            errors.append(f"{cfg.name}: sink {blk.id} loops poll-free without yielding")
    return errors


def _successors(cfg: Cfg) -> dict[str, list[str]]:
    successors: dict[str, list[str]] = {b.id: [] for b in cfg.blocks}
    for edge in cfg.edges:
        successors[edge.source].append(edge.target)
    return successors


def _longest_reactions(
    cfg: Cfg, blocks: dict[str, BasicBlock], start: str, successors: dict[str, list[str]]
) -> list[ReactionPath]:
    """Keep one longest witness per terminal edge instead of expanding every path."""
    order: TopologicalSorter[str] = TopologicalSorter()
    pending = [start]
    visited: set[str] = set()
    while pending:
        cur = pending.pop()
        if cur in visited:
            continue
        visited.add(cur)
        order.add(cur)
        for nxt in successors[cur]:
            if not blocks[nxt].is_poll:
                order.add(nxt, cur)
                pending.append(nxt)

    costs = {start: blocks[start].cost}
    parent: dict[str, str] = {}
    results: list[ReactionPath] = []

    def record(node: str, end: str | None) -> None:
        inner: list[str] = []
        cursor = node
        while cursor != start:
            inner.append(cursor)
            cursor = parent[cursor]
        results.append(ReactionPath(start, tuple(reversed(inner)), end, end is None, costs[node]))

    try:
        for cur in order.static_order():
            if blocks[cur].is_exit:
                record(cur, None)
            for nxt in successors[cur]:
                if blocks[nxt].is_poll:
                    record(cur, nxt)
                else:
                    cost = costs[cur] + blocks[nxt].cost
                    if cost > costs.get(nxt, -1):
                        costs[nxt] = cost
                        parent[nxt] = cur
    except CycleError as exc:
        raise YieldBoundError(f"{cfg.name}: unpolled poll-free cycle from {start}") from exc
    return results


def analyze_cfg_reactions(cfg: Cfg) -> tuple[list[ReactionPath], FnCostTriple]:
    """Compute maximal intra-function reactions and the function's cost triple."""
    blocks = validate_cfg(cfg)
    entry = cfg.entry_block()
    successors = _successors(cfg)
    targets = {edge.target for edge in cfg.edges}
    for block in cfg.blocks:
        if (block.is_entry or block.is_poll or block.id in targets) and not (
            block.is_exit or successors[block.id]
        ):
            raise YieldBoundError(f"{cfg.name}: non-exit dead end at {block.id}")
    all_reactions: list[ReactionPath] = []
    for block in cfg.blocks:
        if block.is_entry or block.is_poll:
            all_reactions.extend(_longest_reactions(cfg, blocks, block.id, successors))

    entry_to_poll = [r for r in all_reactions if r.start == entry.id and not r.is_exit]
    entry_to_exit = [r for r in all_reactions if r.start == entry.id and r.is_exit]
    poll_to_poll = [
        r for r in all_reactions if blocks[r.start].is_poll and not r.is_exit
    ]
    poll_to_exit = [
        r for r in all_reactions if blocks[r.start].is_poll and r.is_exit
    ]

    if entry.is_poll:
        triple = FnCostTriple(
            entry_to_first_poll=0,
            poll_to_poll=max((r.cost for r in poll_to_poll), default=0),
            last_poll_to_exit=max((r.cost for r in poll_to_exit), default=0),
            has_internal_poll=True,
        )
        return all_reactions, triple

    if entry_to_poll and entry_to_exit:
        raise YieldBoundError(
            f"{cfg.name}: mixed poll-free exit and internal poll from entry {entry.id}"
        )
    if entry_to_poll:
        triple = FnCostTriple(
            entry_to_first_poll=max((r.cost for r in entry_to_poll), default=0),
            poll_to_poll=max((r.cost for r in poll_to_poll), default=0),
            last_poll_to_exit=max((r.cost for r in poll_to_exit), default=0),
            has_internal_poll=True,
        )
        return all_reactions, triple

    full = max((r.cost for r in entry_to_exit), default=0)
    triple = FnCostTriple(
        entry_to_first_poll=full,
        poll_to_poll=0,
        last_poll_to_exit=full,
        has_internal_poll=False,
    )
    return all_reactions, triple


def check_call_site(
    caller_pre_cost: int,
    callee_triple: FnCostTriple,
    caller_post_cost: int,
    yield_bound: int,
    *,
    is_recursive: bool = False,
) -> list[str]:
    """Check one call site's compositional reaction-cost bounds against `yield_bound`."""
    _require_nat(caller_pre_cost, "caller_pre_cost")
    _require_nat(caller_post_cost, "caller_post_cost")
    _require_nat(yield_bound, "yield_bound")
    _require_bool(is_recursive, "is_recursive")
    errors: list[str] = []
    if callee_triple.has_internal_poll:
        pre_sum = caller_pre_cost + callee_triple.entry_to_first_poll
        if pre_sum > yield_bound:
            errors.append(
                f"cross-call pre + entry_to_first_poll ({pre_sum}) > yield_bound ({yield_bound})"
            )
        if callee_triple.poll_to_poll > yield_bound:
            errors.append(
                f"callee poll_to_poll ({callee_triple.poll_to_poll}) > yield_bound ({yield_bound})"
            )
        post_sum = callee_triple.last_poll_to_exit + caller_post_cost
        if post_sum > yield_bound:
            errors.append(
                f"cross-call last_poll_to_exit + post ({post_sum}) > yield_bound ({yield_bound})"
            )
    else:
        if is_recursive:
            errors.append("recursive call target lacks internal/entry poll site")
        full_sum = caller_pre_cost + callee_triple.full_cost + caller_post_cost
        if full_sum > yield_bound:
            errors.append(
                f"cross-call pre + callee_full + post ({full_sum}) > yield_bound ({yield_bound})"
            )
    return errors


def verify_function(
    cfg: Cfg, yield_bound: int
) -> tuple[FnCostTriple, list[ReactionPath], list[str]]:
    """Verify polls, sinks, and intra-function reaction bounds for `cfg`."""
    _require_nat(yield_bound, "yield_bound")
    errors = verify_polls(cfg) + verify_sinks(cfg)
    reactions, triple = analyze_cfg_reactions(cfg)
    for rx in reactions:
        if rx.cost > yield_bound:
            errors.append(
                f"{cfg.name}: reaction from {rx.start} costs {rx.cost} > "
                f"yield_bound {yield_bound}"
            )
    return triple, reactions, errors


@dataclass(frozen=True)
class _Summary:
    triple: FnCostTriple
    first_polls_yield: bool


def _summarize(
    fn: ProgramFunction, known: dict[str, _Summary], yield_bound: int
) -> tuple[_Summary, int, list[str]]:
    """Replace each call edge by its prefix, first poll and return suffix.

    A poll-free callee contributes its full cost on the original path. Internal
    poll-to-poll maxima propagate separately, including those of nested calls.
    """
    cfg = fn.cfg
    blocks = cfg.block_map()
    edges = {(e.source, e.target): e for e in cfg.edges}
    interior = 0
    for index, call in enumerate(fn.calls):
        callee = known[call.callee_fn]
        triple = callee.triple
        edge = edges.pop((call.pre_block, call.post_block))
        prefix = f"call{index}"
        while prefix in blocks or prefix + "_poll" in blocks:
            prefix += "_"
        blocks[prefix] = BasicBlock(prefix, triple.entry_to_first_poll)
        edges[call.pre_block, prefix] = CfgEdge(call.pre_block, prefix)
        last = prefix
        if triple.has_internal_poll:
            interior = max(interior, triple.poll_to_poll)
            last = prefix + "_poll"
            blocks[last] = BasicBlock(last, triple.last_poll_to_exit, is_poll=True,
                                      is_real_yield=callee.first_polls_yield)
            edges[prefix, last] = CfgEdge(prefix, last)
        edges[last, call.post_block] = replace(edge, source=last)
    expanded = Cfg(cfg.name, tuple(blocks.values()), tuple(edges.values()))
    reactions, result = analyze_cfg_reactions(expanded)
    errors = verify_sinks(expanded)
    entry = cfg.entry_block()
    first_real = entry.is_real_yield if entry.is_poll else all(
        rx.end is not None and blocks[rx.end].is_real_yield
        for rx in reactions if rx.start == entry.id
    )
    if result.has_internal_poll:
        result = replace(result, poll_to_poll=max(interior, result.poll_to_poll))
    maximum = max(interior, max(rx.cost for rx in reactions))
    if maximum > yield_bound:
        kind = "reaction"
        if fn.calls:
            kind = ("cross-call last_poll_to_exit + post" if result.has_internal_poll
                    and maximum == result.last_poll_to_exit else "cross-call reaction")
            if not result.has_internal_poll:
                kind = "cross-call pre + callee_full + post"
        errors.append(f"{fn.name}: {kind} ({maximum}) > yield_bound ({yield_bound})")
    return _Summary(result, first_real), maximum, errors


def _recursive_edges(functions: dict[str, ProgramFunction]) -> set[tuple[str, str]]:
    """An edge is recursive exactly when the callee can reach its caller."""
    recursive: set[tuple[str, str]] = set()
    for name, fn in functions.items():
        pending = [call.callee_fn for call in fn.calls]
        seen: set[str] = set()
        while pending:
            node = pending.pop()
            if node in seen or node not in functions:
                continue
            seen.add(node)
            for call in functions[node].calls:
                if call.callee_fn == name:
                    recursive.add((node, name))
                pending.append(call.callee_fn)
    return recursive


def verify_program(
    functions: Sequence[ProgramFunction],
    yield_bound: int,
    call_interval: int,
) -> YieldBoundVerdict:
    """Verify a multi-function program and compute its `YieldBoundVerdict`."""
    _require_nat(yield_bound, "yield_bound")
    _require_nat(call_interval, "call_interval")
    if not functions:
        raise YieldBoundError("program must contain at least one function")

    fn_map: dict[str, ProgramFunction] = {}
    for fn in functions:
        _require_name(fn.name, "function.name")
        if fn.name != fn.cfg.name:
            raise YieldBoundError(
                f"function name {fn.name} disagrees with CFG name {fn.cfg.name}"
            )
        if fn.name in fn_map:
            raise YieldBoundError(f"duplicate function {fn.name}")
        fn_map[fn.name] = fn

    recursive = _recursive_edges(fn_map)
    order: TopologicalSorter[str] = TopologicalSorter()
    errors: list[str] = []
    known: dict[str, _Summary] = {}
    max_cost = 0
    for fn in functions:
        order.add(fn.name)
        errors.extend(verify_polls(fn.cfg))
        available = {(e.source, e.target) for e in fn.cfg.edges if not e.is_switch_requested}
        for cs in fn.calls:
            _require_bool(cs.is_recursive, "call.is_recursive")
            if cs.caller_fn != fn.name:
                errors.append(f"call site in {fn.name} declares caller_fn={cs.caller_fn}")
            if cs.callee_fn not in fn_map:
                errors.append(f"{fn.name}: unknown callee {cs.callee_fn}")
                continue
            edge = (cs.pre_block, cs.post_block)
            if edge not in available:
                errors.append(f"{fn.name}: missing, duplicate or switch-requested call edge {edge}")
            else:
                available.remove(edge)
            cyclic = (fn.name, cs.callee_fn) in recursive
            if cyclic or cs.is_recursive:
                entry = fn_map[cs.callee_fn].cfg.entry_block()
                if not entry.is_poll:
                    errors.append(
                        f"{fn.name}: recursive call to {cs.callee_fn} lacks recursive-entry poll"
                    )
                known[cs.callee_fn] = _Summary(FnCostTriple(0, 0, 0, True), entry.is_real_yield)
            if not cyclic:
                order.add(fn.name, cs.callee_fn)

    if not errors:
        # Cutting recursive calls at their mandatory entry polls leaves a DAG.
        # Return suffixes can still accumulate across stack frames. Iterate to
        # a fixed point, refusing growth across a repeated function.
        sequence = tuple(order.static_order())
        for _ in range(2 * len(sequence) + 1):
            previous = known.copy()
            for name in sequence:
                summary, cost, found = _summarize(fn_map[name], known, yield_bound)
                known[name] = summary
                max_cost = max(max_cost, cost)
                errors.extend(found)
            if errors or not recursive or known == previous:
                break
        else:
            errors.append("unbounded poll-free return through recursive calls")
    triples = {name: summary.triple for name, summary in known.items()}

    return YieldBoundVerdict(
        admitted=not errors,
        yield_bound=yield_bound,
        call_interval=call_interval,
        call_bound=call_interval + yield_bound,
        max_reaction_cost=max_cost,
        triples=triples,
        errors=tuple(errors),
    )


def admit_program(
    functions: Sequence[ProgramFunction],
    yield_bound: int,
    call_interval: int,
) -> YieldBoundVerdict:
    """Verify `functions` and raise `YieldBoundError` if any obligation fails."""
    verdict = verify_program(functions, yield_bound, call_interval)
    if not verdict.admitted:
        raise YieldBoundError("; ".join(verdict.errors))
    return verdict


def simulate_invocation_gaps(
    reactions: Sequence[int], call_interval: int, yield_bound: int
) -> tuple[list[int], int]:
    """Simulate the static cost counter matching `ElasticDomain.invocation_gaps`."""
    _require_nat(call_interval, "call_interval")
    _require_nat(yield_bound, "yield_bound")
    call_bound = call_interval + yield_bound
    acc = 0
    gaps: list[int] = []
    for idx, reaction in enumerate(reactions):
        cost = _require_nat(reaction, f"reactions[{idx}]")
        if cost > yield_bound:
            raise YieldBoundError(
                f"reactions[{idx}]={cost} exceeds yield_bound {yield_bound}"
            )
        acc += cost
        if acc >= call_interval:
            if acc > call_bound:
                raise YieldBoundError(
                    f"invocation gap {acc} exceeds call_bound {call_bound}"
                )
            gaps.append(acc)
            acc = 0
    return gaps, acc


def check_tal014_expressiveness(
    schema: CostFacetSchema,
    triple: FnCostTriple,
    *,
    crosses_call: bool,
) -> Tal014ExpressivenessResult:
    """Decide whether `schema` can faithfully express `triple` under `TAL-014`."""
    _require_bool(crosses_call, "crosses_call")
    if schema is CostFacetSchema.TRIPLE_REACTION:
        return Tal014ExpressivenessResult(
            schema=schema,
            expressible=True,
            version_bump_required=False,
            reason="3-tuple (entry_to_first_poll, poll_to_poll, last_poll_to_exit) facet expresses all call shapes",
        )
    if not crosses_call or not triple.has_internal_poll:
        return Tal014ExpressivenessResult(
            schema=schema,
            expressible=True,
            version_bump_required=False,
            reason="no internal-poll call crossing: single scalar cost is exact",
        )
    uniform = (
        triple.entry_to_first_poll == triple.poll_to_poll
        and triple.poll_to_poll == triple.last_poll_to_exit
    )
    if uniform:
        return Tal014ExpressivenessResult(
            schema=schema,
            expressible=True,
            version_bump_required=False,
            reason="uniform triple reduces to a single scalar reaction bound",
        )
    return Tal014ExpressivenessResult(
        schema=schema,
        expressible=False,
        version_bump_required=True,
        reason=(
            "call-crossing internal-poll triple "
            f"({triple.entry_to_first_poll}, {triple.poll_to_poll}, {triple.last_poll_to_exit}) "
            "requires TAL-014 version bump to TripleReactionFacet"
        ),
    )


def inline_call_cfg(
    caller: Cfg, pre_block: str, post_block: str, callee: Cfg
) -> Cfg:
    """Inline `callee` between `pre_block` and `post_block` in `caller` (matching `YieldBound.v`)."""
    c_blocks = validate_cfg(caller)
    validate_cfg(callee)
    if pre_block not in c_blocks or post_block not in c_blocks:
        raise YieldBoundError(f"unknown call-site blocks ({pre_block}, {post_block})")

    callee_entry = callee.entry_block().id
    blocks = tuple(
        replace(b, id=f"caller::{b.id}") for b in caller.blocks
    ) + tuple(
        replace(b, id=f"callee::{b.id}", is_entry=False, is_exit=False)
        for b in callee.blocks
    )

    edges: list[CfgEdge] = [
        replace(e, source=f"caller::{e.source}", target=f"caller::{e.target}")
        for e in caller.edges
        if not (e.source == pre_block and e.target == post_block)
    ]
    edges.append(
        CfgEdge(f"caller::{pre_block}", f"callee::{callee_entry}", is_back_edge=False)
    )
    edges.extend(
        replace(e, source=f"callee::{e.source}", target=f"callee::{e.target}")
        for e in callee.edges
    )
    edges.extend(
        CfgEdge(f"callee::{b.id}", f"caller::{post_block}", is_back_edge=False)
        for b in callee.blocks
        if b.is_exit
    )
    return Cfg(
        name=f"{caller.name}__{callee.name}",
        blocks=blocks,
        edges=tuple(edges),
    )
