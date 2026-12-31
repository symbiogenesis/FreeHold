# SPDX-License-Identifier: Apache-2.0
"""Offline executable port of HandlerGraph's descriptor-only graph filter.

The input is data, never package code. Review applies the closed intent and
explicit default policy to the reference filter's output. Parser declarations
still require independent evidence at admission.
"""

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, fields, replace
from functools import cached_property
from pathlib import Path
from typing import Any

from vos import env, proof_staging
from vos.jsonutil import unique_object
from vos.proofs import strip_comments
from vos.receipts import digest

REFERENCE = "proofs/HandlerGraph.v"


class ComposerError(ValueError):
    """A descriptor or reference is malformed, unsupported or inconsistent."""


@dataclass(frozen=True)
class Edge:
    edge_owner: int
    edge_target: int
    edge_intent: int
    edge_from: int
    edge_to: int
    edge_limit: int
    edge_world: int
    edge_format: int
    edge_bounds: int
    edge_ring: int


@dataclass(frozen=True)
class Descriptor:
    package_id: str
    desc_manifest: int
    desc_edges: tuple[Edge, ...]


@dataclass(frozen=True)
class CompositionInput:
    descriptors: tuple[Descriptor, ...]
    roster: tuple[int, ...]
    type_count: int
    intent_count: int
    world_count: int
    inventory: frozenset[int]
    verified_parsers: frozenset[int]
    ring_depth_ceiling: int
    route_defaults: tuple[str, ...] = ()


@dataclass(frozen=True)
class Graph:
    graph_nodes: tuple[int, ...]
    graph_edges: tuple[Edge, ...]


@dataclass(frozen=True)
class RefusedEdge:
    descriptor: int
    position: int
    edge: Edge
    failed_conjuncts: tuple[int, ...]


def canonical_bytes(value: object) -> bytes:
    """One byte representation, including a final LF, for an artifact binding."""
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _object(value: object, keys: set[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ComposerError(f"{where}: expected exactly {sorted(keys)}")
    return value


def _natural(value: object, where: str) -> int:
    if type(value) is not int or value < 0:
        raise ComposerError(f"{where}: expected a natural number")
    return value


def _array(value: object, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise ComposerError(f"{where}: expected an array")
    return value


def _numbers(value: object, where: str) -> tuple[int, ...]:
    result = tuple(_natural(item, where) for item in _array(value, where))
    if len(set(result)) != len(result):
        raise ComposerError(f"{where}: duplicate index")
    return result


def document(composition: CompositionInput) -> dict[str, object]:
    """Schema 1 is only the descriptor projection spec_compose actually reads."""
    return {"schema_version": 1,
            "descriptors": [asdict(item) for item in composition.descriptors],
            "roster": composition.roster,
            "type_count": composition.type_count,
            "intent_count": composition.intent_count,
            "world_count": composition.world_count,
            "inventory": sorted(composition.inventory),
            "verified_parsers": sorted(composition.verified_parsers),
            "ring_depth_ceiling": composition.ring_depth_ceiling,
            **({"route_defaults": list(composition.route_defaults)} if composition.route_defaults else {})}


def parse_document(value: object) -> CompositionInput:
    defaults: tuple[str, ...] = ()
    if isinstance(value, dict) and "route_defaults" in value:
        value = dict(value)
        items = _array(value.pop("route_defaults"), "route_defaults")
        if any(not isinstance(item, str) or not re.fullmatch("[0-9a-f]{64}", item) for item in items):
            raise ComposerError("route_defaults: expected lowercase SHA-256 identities")
        defaults = tuple(sorted(items))
        if len(defaults) != len(set(defaults)):
            raise ComposerError("duplicate route default")
    raw = _object(value, {"schema_version", "descriptors", "roster", "type_count",
                          "intent_count", "world_count", "inventory", "verified_parsers",
                          "ring_depth_ceiling"}, "composition")
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        raise ComposerError("composition: unsupported schema_version")
    descriptors: list[Descriptor] = []
    edge_fields = {field.name for field in fields(Edge)}
    for index, item in enumerate(_array(raw["descriptors"], "descriptors")):
        row = _object(item, {"package_id", "desc_manifest", "desc_edges"},
                      f"descriptor {index}")
        name = row["package_id"]
        if not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9-]*", name) is None:
            raise ComposerError(f"descriptor {index}: invalid package_id")
        edges: list[Edge] = []
        for item_edge in _array(row["desc_edges"], "desc_edges"):
            edge = _object(item_edge, edge_fields, "edge")
            edges.append(Edge(**{key: _natural(val, key) for key, val in edge.items()}))
        descriptors.append(Descriptor(name, _natural(row["desc_manifest"], "desc_manifest"),
                                      tuple(edges)))
    if len({item.package_id for item in descriptors}) != len(descriptors):
        raise ComposerError("descriptors: duplicate package_id")
    roster = _numbers(raw["roster"], "roster")
    if any(index >= len(descriptors) for index in roster):
        raise ComposerError("roster: missing descriptor")
    return CompositionInput(tuple(descriptors), roster,
                            _natural(raw["type_count"], "type_count"),
                            _natural(raw["intent_count"], "intent_count"),
                            _natural(raw["world_count"], "world_count"),
                            frozenset(_numbers(raw["inventory"], "inventory")),
                            frozenset(_numbers(raw["verified_parsers"], "verified_parsers")),
                            _natural(raw["ring_depth_ceiling"], "ring_depth_ceiling"), defaults)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    return unique_object(pairs, duplicate_error=lambda key: ComposerError(f"duplicate JSON key: {key}"))


def load_document(root: Path, relative: str) -> CompositionInput:
    path = root / relative
    if (Path(relative).is_absolute() or ".." in Path(relative).parts
            or not path.resolve().is_relative_to(root.resolve())):
        raise ComposerError("composition path must stay inside the repository")
    try:
        value: object = json.loads(path.read_text(encoding="utf-8"),
                                   object_pairs_hook=_unique_object)
        return parse_document(value)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ComposerError(f"cannot read composition {relative}: {error}") from error


def edge_conjuncts(composition: CompositionInput, edge: Edge) -> tuple[bool, ...]:
    """The twelve ordered predicates of HandlerGraph.edge_conjuncts."""
    manifest = (composition.descriptors[edge.edge_owner].desc_manifest
                if edge.edge_owner < len(composition.descriptors) else 0)
    return edge_conjuncts_for_manifest(composition, edge, manifest)


def edge_conjuncts_for_manifest(composition: CompositionInput, edge: Edge,
                              manifest: int) -> tuple[bool, ...]:
    """Check a known owner's manifest without requiring its peers' descriptors."""
    return (edge.edge_owner in composition.roster,
            edge.edge_target in composition.roster,
            edge.edge_limit > 0,
            edge.edge_intent < composition.intent_count,
            edge.edge_from < composition.type_count,
            edge.edge_to < composition.type_count,
            edge.edge_world < composition.world_count,
            edge.edge_format in composition.inventory,
            edge.edge_format in composition.verified_parsers,
            edge.edge_bounds <= manifest,
            edge.edge_ring > 0,
            edge.edge_ring <= composition.ring_depth_ceiling)


@dataclass(frozen=True)
class Evaluation:
    """One ordered filter result bound to its immutable input."""

    source: CompositionInput
    graph: Graph
    refused: tuple[RefusedEdge, ...]

    def document(self) -> dict[str, object]:
        return {"schema_version": 1,
                "descriptors_sha256": hashlib.sha256(canonical_bytes(document(self.source))).hexdigest(),
                "package_ids": [self.source.descriptors[index].package_id
                                for index in self.source.roster],
                "graph": asdict(self.graph),
                **({"route_defaults": self.source.route_defaults} if self.source.route_defaults else {})}

    @cached_property
    def routes(self) -> dict[RouteKey, Route]:
        return reviewed_routes(self)

    @cached_property
    def data(self) -> bytes:
        return canonical_bytes(self.document())

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def validate(self, data: bytes, package_ids: tuple[str, ...] | None = None) -> None:
        if data != self.data:
            raise ComposerError("graph differs from the declared descriptors and roster")
        if package_ids is not None and package_ids != tuple(
                self.source.descriptors[index].package_id for index in self.source.roster):
            raise ComposerError("graph package_ids differ from the boot roster")


INTENTS = ("view", "edit", "render", "play", "convert-to", "share")
type RouteKey = tuple[int, str, int, int]


@dataclass(frozen=True, order=True)
class Handler:
    owner: str
    target: str
    format: int
    authority: int
    limit: int
    ring: int

    def identity(self, key: RouteKey) -> str:
        """Bind every edge field, using package identities in place of roster positions."""
        return hashlib.sha256(canonical_bytes({"key": key, "handler": asdict(self)})).hexdigest()


@dataclass(frozen=True)
class Route:
    key: RouteKey
    candidates: tuple[Handler, ...]
    selected: Handler

    def describe(self) -> dict[str, object]:
        return {"key": self.key, "selected": self.selected.identity(self.key),
                "candidates": [dict(asdict(item), id=item.identity(self.key))
                               for item in self.candidates]}


def reviewed_routes(result: Evaluation) -> dict[RouteKey, Route]:
    """Apply the install policy after the ordered reference filter."""
    source = result.source
    if result.refused or source.intent_count > len(INTENTS):
        raise ComposerError("cannot review refused edges or unknown intents")
    groups: dict[RouteKey, set[Handler]] = {}
    for index in source.roster:
        owner = source.descriptors[index]
        for edge in owner.desc_edges:
            if edge.edge_owner != index:
                raise ComposerError(f"{owner.package_id} declares another owner's handler")
            key = (edge.edge_from, INTENTS[edge.edge_intent], edge.edge_to, edge.edge_world)
            handler = Handler(owner.package_id, source.descriptors[edge.edge_target].package_id,
                              edge.edge_format, edge.edge_bounds, edge.edge_limit, edge.edge_ring)
            members = groups.setdefault(key, set())
            if handler in members:
                raise ComposerError(f"{key}: duplicate handler edge")
            members.add(handler)
    choices = set(source.route_defaults)
    if len(choices) != len(source.route_defaults):
        raise ComposerError("duplicate route default")
    routes: dict[RouteKey, Route] = {}
    for key, members in sorted(groups.items()):
        candidates = tuple(sorted(members))
        if len(candidates) == 1:
            selected = candidates[0]
        else:
            picked = [item for item in candidates if item.identity(key) in choices]
            if len(picked) != 1:
                options = [dict(asdict(item), id=item.identity(key)) for item in candidates]
                raise ComposerError(f"{key}: require one explicit route default among {options}")
            selected = picked[0]
            choices.remove(selected.identity(key))
        routes[key] = Route(key, candidates, selected)
    if choices:
        raise ComposerError("stale or unnecessary route default")
    return routes


def resolve(routes: dict[RouteKey, Route], key: RouteKey, limit: int, authority: int) -> Handler:
    """Select once, then check the declared numeric bounds without fallback."""
    route = routes.get(key)
    if route is None:
        raise ComposerError(f"{key}: no admitted route")
    if route.selected.limit > limit or route.selected.authority > authority:
        raise ComposerError(f"{key}: selected route exceeds request bounds")
    return route.selected


def member_initializer(routes: dict[RouteKey, Route], key: RouteKey, limit: int,
                       authority: int, version: int) -> str:
    """Materialize the reviewed host [member conversion](../../components/router/include/vos_router.h)."""
    item = resolve(routes, key, limit, authority)
    source, intent, output, _ = key
    if intent != "convert-to" or item.authority != 1:
        raise ComposerError("member extraction requires a read-only conversion")
    if (not 0 <= version < 2**64 or max(source, output, item.limit) >= 2**32):
        raise ComposerError("member selection exceeds the host profile")
    octets = ", ".join(f"0x{byte:02x}" for byte in bytes.fromhex(item.identity(key)))
    return (f"{{ .edge = {{{{{octets}}}}}, .package_version = UINT64_C({version}), "
            f".input_type = {source}U, .output_type = {output}U, "
            f".rights = {item.authority}U, .limit = {item.limit}U }}")


def evaluate(composition: CompositionInput) -> Evaluation:
    """Decide each roster edge once, retaining every failed predicate in order."""
    accepted: list[Edge] = []
    refused: list[RefusedEdge] = []
    for index in composition.roster:
        for position, edge in enumerate(composition.descriptors[index].desc_edges):
            checks = edge_conjuncts(composition, edge)
            if all(checks):
                accepted.append(edge)
            else:
                failed = tuple(k for k, good in enumerate(checks) if not good)
                refused.append(RefusedEdge(index, position, edge, failed))
    result = Evaluation(composition, Graph(composition.roster, tuple(accepted)), tuple(refused))
    if composition.route_defaults:
        _ = result.routes
    return result


def compose(composition: CompositionInput) -> Graph:
    """Filter the requested roster in declaration order. Admission is separate."""
    return evaluate(composition).graph


def refused_edges(composition: CompositionInput) -> tuple[RefusedEdge, ...]:
    return evaluate(composition).refused


def graph_document(composition: CompositionInput) -> dict[str, object]:
    return evaluate(composition).document()


def graph_bytes(composition: CompositionInput) -> bytes:
    return evaluate(composition).data


def graph_sha256(composition: CompositionInput) -> str:
    return evaluate(composition).sha256


def validate_graph(composition: CompositionInput, data: bytes,
                   package_ids: tuple[str, ...] | None = None) -> None:
    """Hold exact canonical bytes and, when supplied, the boot roster's order."""
    evaluate(composition).validate(data, package_ids)


def _body(source: str, name: str) -> str:
    match = re.search(r"\bDefinition " + re.escape(name)
                      + r"\b[^=]*:=\s*(.*?)\.\s*(?=Definition|Example|Lemma|Theorem|$)",
                      source, re.DOTALL)
    if match is None:
        raise ComposerError(f"reference: cannot read definition {name}")
    return " ".join(match[1].split())


def _nat_list(body: str) -> tuple[int, ...]:
    numbers = tuple(int(item) for item in re.findall(r"\bcons (\d+)\b", body))
    remainder = re.sub(r"\bcons \d+\b|\bnil\b|[()]|\s", "", body)
    if remainder or not numbers:
        raise ComposerError("reference: unsupported natural list")
    return numbers


def _reference_fixture(source: str) -> tuple[CompositionInput, tuple[Edge, ...]]:
    """Read witness values, never duplicate their literals in the host oracle."""
    edges: dict[str, Edge] = {}
    for match in re.finditer(r"Definition (e_\w+) : Edge := edge_of ([\d ]+)\.", source):
        values = [int(item) for item in match[2].split()]
        if len(values) != len(fields(Edge)):
            raise ComposerError("reference: edge_of arity changed")
        edges[match[1]] = Edge(*values)
    decode = edges.get("e_decode")
    if decode is None:
        raise ComposerError("reference: missing e_decode")
    spoiled_body = _body(source, "spoiled_edges")
    spoiled = tuple(replace(decode, **{"edge_" + field: int(value)})
                    for field, value in re.findall(r"set_(\w+) (\d+) e_decode", spoiled_body))
    stripped = re.sub(r"cons|set_\w+ \d+ e_decode|nil|[()]|\s", "", spoiled_body)
    if stripped or len(spoiled) != 12:
        raise ComposerError("reference: unsupported spoiled-edge family")
    descriptor_body = _body(source, "demo_descriptor")
    descriptors: list[Descriptor] = []
    # Only the graph projection is read; node-admission/template fields are not
    # part of spec_compose and remain separate obligations.
    for index in range(5):
        match = re.search(r"\| " + str(index) + r" => descriptor_of (.*?) (\d+) "
                          r"(?:BaseImage|PackageSupplied)\b", descriptor_body)
        if match is None:
            raise ComposerError(f"reference: missing descriptor {index}")
        expression = match[1]
        names = re.findall(r"\be_\w+\b|\bspoiled_edges\b", expression)
        rest = re.sub(r"\be_\w+\b|\bspoiled_edges\b|\bcons\b|\bnil\b|[()]|\s", "", expression)
        if rest:
            raise ComposerError("reference: unsupported descriptor edges")
        declared = tuple(edge for name in names
                         for edge in (spoiled if name == "spoiled_edges" else (edges[name],)))
        descriptors.append(Descriptor(f"fixture-{index}", int(match[2]), declared))
    demo = _body(source, "demo")
    def literal(name: str) -> int:
        match = re.search(r"\b" + name + r" := (\d+);", demo)
        if match is None:
            raise ComposerError(f"reference: missing demo literal {name}")
        return int(match[1])
    inventory = re.search(r"in_inventory := fun f => Nat.ltb f (\d+);", demo)
    parser = re.search(r"verified_parser := fun f => negb \(Nat.eqb f (\d+)\);", demo)
    if inventory is None or parser is None:
        raise ComposerError("reference: unsupported format declarations")
    # The reference parser predicate is total. Materialize every format the
    # finite witness actually asks it about, including off-inventory formats.
    formats = {edge.edge_format for descriptor in descriptors for edge in descriptor.desc_edges}
    composition = CompositionInput(tuple(descriptors), _nat_list(_body(source, "demo_roster")),
                                   literal("type_count"), literal("intent_count"),
                                   literal("world_count"), frozenset(range(int(inventory[1]))),
                                   frozenset(formats - {int(parser[1])}),
                                   literal("ring_depth_ceiling"))
    return composition, spoiled


def _reference_predicates(source: str) -> tuple[str, ...]:
    body = _body(source, "edge_conjuncts")
    expressions: list[str] = []
    while "fun e =>" in body:
        start = body.index("fun e =>") + len("fun e =>")
        depth = 0
        end = start
        for end in range(start, len(body)):
            if body[end] == "(":
                depth += 1
            elif body[end] == ")":
                if depth == 0:
                    break
                depth -= 1
        expressions.append(body[start:end].strip())
        body = body[end + 1:]
    if len(expressions) != 12:
        raise ComposerError("reference: edge conjunct count changed")
    return tuple(expressions)


def _reference_check(expression: str, composition: CompositionInput, edge: Edge) -> bool:
    """Evaluate the small read-only predicate grammar, separately from the port."""
    expression = re.sub(r"e\.\((edge_\w+)\)",
                        lambda match: str(getattr(edge, match[1])), expression)
    expression = re.sub(r"\(m\.\(descriptor\) (\d+)\)\.\(desc_manifest\)",
                        lambda match: str(composition.descriptors[int(match[1])].desc_manifest),
                        expression)
    expression = re.sub(r"m\.\((type_count|intent_count|world_count|ring_depth_ceiling)\)",
                        lambda match: str(getattr(composition, match[1])), expression)
    if match := re.fullmatch(r"mem_nat (\d+) r", expression):
        return int(match[1]) in composition.roster
    if match := re.fullmatch(r"Nat\.(ltb|leb) (\d+) (\d+)", expression):
        return int(match[2]) < int(match[3]) if match[1] == "ltb" else int(match[2]) <= int(match[3])
    if match := re.fullmatch(r"m\.\((in_inventory|verified_parser)\) (\d+)", expression):
        values = composition.inventory if match[1] == "in_inventory" else composition.verified_parsers
        return int(match[2]) in values
    raise ComposerError(f"reference: unsupported predicate {expression}")


def compare_reference(root: Path) -> dict[str, object]:
    """Source comparison, not extraction, proof execution or a kernel verdict."""
    raw = (root / REFERENCE).read_bytes()
    source = strip_comments(raw.decode("utf-8"))
    composition, spoiled = _reference_fixture(source)
    predicates = _reference_predicates(source)
    declared = tuple(edge for index in composition.roster
                     for edge in composition.descriptors[index].desc_edges)
    expected = tuple(tuple(_reference_check(p, composition, edge) for p in predicates)
                     for edge in declared)
    actual = tuple(edge_conjuncts(composition, edge) for edge in declared)
    failures: list[str] = []
    if actual != expected:
        failures.append("predicate decisions disagree with the source reference")
    reference_graph = Graph(composition.roster, tuple(edge for edge, checks in zip(declared, expected, strict=True)
                                                    if all(checks)))
    evaluated = evaluate(composition)
    if evaluated.graph != reference_graph:
        failures.append("composed graph disagrees with the reference filter")
    for index, edge in enumerate(spoiled):
        checks = edge_conjuncts(composition, edge)
        if tuple(k for k, good in enumerate(checks) if not good) != (index,):
            failures.append(f"spoiled edge {index} does not break exactly conjunct {index}")
        weakened = tuple(item for item, row in zip(declared, expected, strict=True)
                         if all(value for k, value in enumerate(row) if k != index))
        if edge not in weakened or len(weakened) != len(reference_graph.graph_edges) + 1:
            failures.append(f"dropped conjunct {index} lacks its additional edge")
    return {"scope": "source-reference-comparison", "reference": REFERENCE,
            "reference_sha256": hashlib.sha256(raw).hexdigest(),
            "declared_edges": len(declared), "accepted_edges": len(reference_graph.graph_edges),
            "spoiled_edges": len(spoiled), "dropped_conjuncts": len(predicates),
            "passed": not failures, "failures": failures,
            "graph_sha256": evaluated.sha256}


def reference_fixture(root: Path) -> CompositionInput:
    """The source's synthetic demo descriptor projection, for reproducible checks."""
    return _reference_fixture(strip_comments((root / REFERENCE).read_text(encoding="utf-8")))[0]


def _gallina_list(items: tuple[str, ...]) -> str:
    result = "nil"
    for item in reversed(items):
        result = f"cons ({item}) ({result})"
    return result


def _gallina_graph(graph: Graph) -> str:
    nodes = _gallina_list(tuple(str(index) for index in graph.graph_nodes))
    edges = _gallina_list(tuple("edge_of " + " ".join(str(value) for value in asdict(edge).values())
                               for edge in graph.graph_edges))
    return f"{{| graph_nodes := {nodes}; graph_edges := {edges} |}}"


def reference_program(root: Path) -> str:
    """Turn executable results into equalities Rocq decides against the source."""
    composition = reference_fixture(root)
    lines = ["(* Generated finite comparison, not an implementation proof. *)",
             "Require Import HandlerGraph."]
    names: list[str] = []
    def example(name: str, proposition: str) -> None:
        names.append(name)
        lines.append(f"Example {name} : {proposition} := eq_refl.")
    evaluated = evaluate(composition)
    example("composer_graph_agrees", "demo_graph = " + _gallina_graph(evaluated.graph))
    declared = tuple((edge, edge_conjuncts(composition, edge)) for index in composition.roster
                     for edge in composition.descriptors[index].desc_edges)
    for index in range(12):
        weakened = Graph(composition.roster, tuple(edge for edge, checks in declared
                          if all(good for k, good in enumerate(checks) if k != index)))
        example(f"composer_drop_{index}",
                f"compose_without {index} demo demo_ambient demo_roster = " + _gallina_graph(weakened))
    for index, refused in enumerate(evaluated.refused):
        checks = _gallina_list(tuple("true" if value else "false"
                                    for value in edge_conjuncts(composition, refused.edge)))
        example(f"composer_spoiled_{index}",
                f"map_over (fun p => p (spoiled_at {index})) (edge_conjuncts demo demo_roster) = {checks}")
    for length in range(len(composition.roster) + 1):
        current = replace(composition, roster=composition.roster[:length])
        roster = _gallina_list(tuple(str(index) for index in current.roster))
        example(f"composer_roster_{length}",
                f"spec_compose demo probing_ambient ({roster}) = " + _gallina_graph(compose(current)))
    lines.extend(f"Print Assumptions {name}." for name in names)
    return "\n".join(lines) + "\n"


def prove_reference(root: Path) -> dict[str, object]:
    """Focused finite reference comparison in this checkout's native guest lane."""
    if sys.platform == "win32":
        raise ComposerError("reference compilation needs the guest lane")
    work = (env.lane_root(env.lane_of(root)) / "composer-reference").resolve()
    if (work.is_relative_to(root.resolve()) or work.is_relative_to(Path("/tmp"))  # noqa: S108
            or work.is_relative_to(Path("/var/tmp"))  # noqa: S108
            or env.filesystem(work) in env.CROSS_OS_FILESYSTEMS | env.VOLATILE_FILESYSTEMS):
        raise ComposerError(f"reference outputs need persistent native lane storage: {work}")
    work.mkdir(parents=True, exist_ok=True)
    result_path = work / "result.json"
    result_path.unlink(missing_ok=True)
    source = work / "HandlerGraph.v"
    producer = root / "tools/vos/composer.py"
    producer_digest = digest(producer)
    producer_inputs = {name: digest(root / name) for name in proof_staging.IMPLEMENTATION_SOURCES}
    staged = proof_staging.stage(root, work, ("HandlerGraph.v",))
    program = reference_program(root)
    comparison = work / "ComposerComparison.v"
    comparison.write_text(program, encoding="utf-8", newline="")
    logs = env.log_root() / env.lane_of(root) / "composer-reference"
    logs.mkdir(parents=True, exist_ok=True)
    commands = [[*env.rocq_command(), "-q", "-Q", str(work), "", str(artifact)]
                for artifact in (*staged.sources, comparison)]
    commands.append([*env.rocqchk_command(), "-silent", "-Q", str(work), "", "ComposerComparison"])
    log_paths: list[str] = []
    for index, command in enumerate(commands):
        done = subprocess.run(command, cwd=work, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", check=False, timeout=180)
        path = logs / f"phase-{index}.log"
        path.write_text(done.stdout + done.stderr, encoding="utf-8", newline="")
        log_paths.append(str(path))
        if done.returncode:
            raise ComposerError(f"reference phase {index} exited {done.returncode}: {path}")
    staged.validate(root)
    if (producer_digest != digest(producer)
            or producer_inputs != {name: digest(root / name) for name in producer_inputs}
            or program != reference_program(root)):
        raise ComposerError("reference comparison inputs changed during the run")
    result: dict[str, object] = {
        "scope": "finite-compiled-reference-comparison", "passed": True,
        "reference_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "proof_inputs_sha256": staged.inputs,
        "staging_inputs_sha256": producer_inputs,
        "producer_sha256": producer_digest,
        "program_sha256": hashlib.sha256(program.encode("utf-8")).hexdigest(),
        "program": str(comparison), "logs": log_paths}
    result_path.write_bytes(canonical_bytes(result))
    return result
