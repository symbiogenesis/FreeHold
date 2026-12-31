# SPDX-License-Identifier: Apache-2.0
"""Typed graph filtering, recomposition, canonical binding and source comparisons."""

import hashlib
import json
import tempfile
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import composer as c
from vos.cli import composer as cli

ROOT = Path(__file__).resolve().parents[2]


def _reference() -> None:
    result = c.compare_reference(ROOT)
    ensure(result["passed"] is True, str(result))
    ensure(result["accepted_edges"] == 4 and result["spoiled_edges"] == 12,
           "source witness must exercise acceptance and every refusal conjunct")


def _binding() -> None:
    composition = c.reference_fixture(ROOT)
    data = c.graph_bytes(composition)
    decoded = c.parse_document(json.loads(c.canonical_bytes(c.document(composition))))
    ensure(data == c.graph_bytes(decoded), "round trip must preserve canonical bytes")
    c.validate_graph(composition, data, tuple(f"fixture-{i}" for i in composition.roster))
    for changed, roster in ((data + b" ", None), (data, ("foreign",))):
        try:
            c.validate_graph(composition, changed, roster)
        except c.ComposerError:
            continue
        raise AssertionError("a changed graph or roster must fail its binding")
    changed = replace(composition, ring_depth_ceiling=composition.ring_depth_ceiling + 1)
    ensure(c.graph_sha256(changed) != c.graph_sha256(composition),
           "descriptor changes must alter the graph binding")


def _recomposition() -> None:
    composition = c.reference_fixture(ROOT)
    original = c.compose(composition)
    for count in range(len(composition.roster) + 1):
        current = replace(composition, roster=composition.roster[:count])
        graph = c.compose(current)
        ensure(graph.graph_nodes == current.roster, "node list is exactly the requested roster")
        ensure(all(edge.edge_owner in graph.graph_nodes and edge.edge_target in graph.graph_nodes
                   for edge in graph.graph_edges), "recomposed graph must be closed")
    ensure(c.compose(composition) == original, "successor compositions must leave prior graphs unchanged")
    empty = replace(composition, roster=())
    ensure(c.compose(empty) == c.Graph((), ()), "empty roster composes no ambient or script edges")


def _malformed() -> None:
    document = json.loads(c.canonical_bytes(c.document(c.reference_fixture(ROOT))))
    for key, value in (("schema_version", True), ("type_count", -1), ("intent_count", False),
                       ("roster", [99]), ("roster", [0, 0]), ("inventory", [0, 0]),
                       ("script", "run-me")):
        changed = {**document, key: value}
        try:
            c.parse_document(changed)
        except c.ComposerError:
            continue
        raise AssertionError(f"malformed field accepted: {key}={value}")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "duplicate.json").write_text('{"schema_version":1,"schema_version":1}',
                                              encoding="utf-8")
        try:
            c.load_document(root, "duplicate.json")
        except c.ComposerError:
            return
    raise AssertionError("duplicate JSON keys accepted")


def _spoil_every_field() -> None:
    composition = c.reference_fixture(ROOT)
    graph = c.compose(composition)
    edge = graph.graph_edges[0]
    for key in asdict(edge):
        bad = {**asdict(edge), key: True}
        document = json.loads(c.canonical_bytes(c.document(composition)))
        document["descriptors"][0]["desc_edges"] = [bad]
        try:
            c.parse_document(document)
        except c.ComposerError:
            continue
        raise AssertionError(f"edge natural accepted bool: {key}")


def _source_change_detected() -> None:
    source = (ROOT / c.REFERENCE).read_text(encoding="utf-8")
    source = source.replace("Nat.ltb 0 e.(edge_limit)", "Nat.leb 0 e.(edge_limit)")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "proofs").mkdir()
        (root / c.REFERENCE).write_text(source, encoding="utf-8")
        ensure(c.compare_reference(root)["passed"] is False,
               "a weakened source predicate must disagree with the executable port")


def _cli() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        fixture = c.reference_fixture(ROOT)
        (root / "input.json").write_bytes(c.canonical_bytes(c.document(fixture)))
        output = StringIO()
        with patch.object(cli.corpus, "find_root", return_value=root), redirect_stdout(output):
            with patch.object(c, "edge_conjuncts", wraps=c.edge_conjuncts) as decide:
                ensure(cli.main(["compose", "input.json", "--output", "out/graph.json"]) == 0,
                       "CLI should emit canonical graph")
            declared = [edge for i in fixture.roster for edge in fixture.descriptors[i].desc_edges]
            ensure([call.args[1] for call in decide.call_args_list] == declared,
                   "the CLI must evaluate each declared edge once in roster order")
            summary = json.loads(output.getvalue())
            data = (root / "out/graph.json").read_bytes()
            ensure(summary["graph_sha256"] == hashlib.sha256(data).hexdigest()
                   and (summary["accepted_edges"], summary["refused_edges"]) == (4, 12),
                   "the CLI must describe the exact emitted graph")
            ensure(cli.main(["compose", "input.json", "--output", "tracked.json"]) == 1,
                   "CLI generated artifacts belong in out/")
        ensure((root / "out/graph.json").read_bytes() == c.graph_bytes(fixture), "CLI graph bytes")


def _routes() -> None:
    from itertools import permutations

    key = (0, "convert-to", 1, 0)
    a = c.Edge(0, 1, 4, 0, 1, 16, 0, 2, 1, 2)
    b = replace(a, edge_owner=1, edge_target=0, edge_limit=4)
    source = c.CompositionInput((c.Descriptor("reader", 2, (a,)), c.Descriptor("editor", 2, (b,))),
                                (0, 1), 2, 6, 1, frozenset({2}), frozenset({2}), 2)
    chosen = c.Handler("reader", "editor", 2, 1, 16, 2)
    other = c.Handler("editor", "reader", 2, 1, 4, 2)
    identity = chosen.identity(key)
    current = replace(source, route_defaults=(identity,))
    result = c.evaluate(current)
    ensure(c.resolve(result.routes, key, 16, 1) == chosen, "explicit handler selected")
    for roster in permutations(source.roster):
        reordered = replace(current, roster=roster)
        ensure(c.evaluate(reordered).routes == result.routes, "package order changed handler")
    renumbered = replace(current, descriptors=(
        c.Descriptor("editor", 2, (replace(b, edge_owner=0, edge_target=1),)),
        c.Descriptor("reader", 2, (replace(a, edge_owner=1, edge_target=0),))))
    ensure(c.evaluate(renumbered).routes == result.routes, "renumbering substituted handler")
    for limits in ((15, 1), (16, 0), (4, 1)):
        try:
            c.resolve(result.routes, key, *limits)
        except c.ComposerError:
            continue
        raise AssertionError("bound violation fell back to cheaper handler")
    for invalid in (source, replace(source, intent_count=7), replace(current, route_defaults=(identity, identity)),
                    replace(current, route_defaults=(identity, other.identity(key))),
                    replace(current, descriptors=(replace(source.descriptors[0], desc_edges=(a, a)),
                                                  source.descriptors[1])),
                    replace(current, descriptors=(replace(source.descriptors[0], desc_edges=(b,)),
                                                  source.descriptors[1])),
                    replace(current, descriptors=(source.descriptors[0], c.Descriptor("editor", 2, ()))),
                    *(replace(current, descriptors=(replace(source.descriptors[0], desc_edges=(edge,)),
                                                    source.descriptors[1]))
                      for edge in (replace(a, edge_limit=15), replace(a, edge_ring=1),
                                   replace(a, edge_bounds=2), replace(a, edge_target=0),
                                   replace(a, edge_format=3), replace(a, edge_world=1)))):
        try:
            _ = c.evaluate(invalid).routes
        except c.ComposerError:
            continue
        raise AssertionError(f"accepted invalid route choices {invalid}")
    successor = replace(source, route_defaults=(other.identity(key),))
    ensure(c.graph_bytes(successor) != result.data, "graph failed to bind choice")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for name, item in (("new", successor), ("old", current), ("empty", replace(source, roster=()))):
            (root / name).write_bytes(c.canonical_bytes(c.document(item)))
        (root / "graph").write_bytes(result.data)
        with patch.object(cli.corpus, "find_root", return_value=root), redirect_stdout(StringIO()) as output:
            ensure(cli.main(["routes", "new", "--previous", "old", "--json"]) == 0, "review routes")
            change, = json.loads(output.getvalue())["changes"]
            ensure(change["before"]["selected"] == identity and
                   change["after"]["selected"] == other.identity(key), "wrong successor selection")
            ensure(cli.main(["routes", "new", "--graph", "graph"]) == 1, "accepted stale graph")
            ensure(cli.main(["routes", "old", "--graph", "graph", "--resolve",
                             "0", "convert-to", "1", "0", "16", "1"]) == 0, "exact bounds")
            for version, expected in (("9", 0), ("-1", 1), (str(2**64), 1)):
                ensure(cli.main(["routes", "old", "--member-version", version, "--resolve",
                                 "0", "convert-to", "1", "0", "16", "1"]) == expected,
                       "member initializer version bound")
            ensure("UINT64_C(9)" in output.getvalue(), "missing reviewed initializer")
            ensure(cli.main(["routes", "empty", "--previous", "new"]) == 0 and
                   "current absent" in output.getvalue(), "missing removal")
            ensure(cli.main(["routes", "new", "--previous", "empty"]) == 0 and
                   "before absent" in output.getvalue(), "missing addition")
            ensure(cli.main(["routes", "old", "--resolve", "0", "play", "1", "0", "16", "1"]) == 1,
                   "unknown route")


def _compiled_reference() -> None:
    ensure(c.prove_reference(ROOT)["passed"] is True, "compiled reference disagreement")


def cases() -> list[Case]:
    return [Case("source-reference", _reference), Case("canonical-binding", _binding),
            Case("recomposition-closure", _recomposition), Case("malformed-input", _malformed),
            Case("edge-natural-types", _spoil_every_field), Case("source-change", _source_change_detected),
            Case("compose-cli", _cli), Case("typed-route-review", _routes),
            Case("compiled-reference", _compiled_reference, slow=True, lane="toolchain")]
