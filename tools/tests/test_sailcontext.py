# SPDX-License-Identifier: Apache-2.0
"""Compiler navigation, recorded-owner freshness and bounded portable output."""

import hashlib
import io
import json
import os
from collections.abc import Generator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from jsonschema import Draft202012Validator

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import sailbundle, sailcontext
from vos.cli import sail_context

FIRST = ("// café\r\n"
         "val shared : int -> int\r\n"
         "function shared(x) = target(x)\r\n"
         "register state : int\r\n"
         "type word = bits(8)\r\n"
         "let initial = target(0)\r\n"
         'ZERO <-> "zero"\r\n')
SECOND = 'function clause shared(y) = target(y)\nONE <-> "one"\n'


def _slot(file: str, text: str, fragment: str) -> dict[str, object]:
    raw = text.encode("utf-8")
    begin = raw.index(fragment.encode("utf-8"))
    end = begin + len(fragment.encode("utf-8"))
    return {"contents": fragment, "file": file,
            "loc": [raw.count(b"\n", 0, begin) + 1, raw.rfind(b"\n", 0, begin) + 1, begin,
                    raw.count(b"\n", 0, end) + 1, raw.rfind(b"\n", 0, end) + 1, end]}


def _link(file: str, text: str, name: str, *, kind: str = "function") -> dict[str, object]:
    begin = text.encode("utf-8").index(name.encode("utf-8"))
    return {"type": kind, "id": name, "file": file, "loc": [begin, begin + len(name.encode("utf-8"))]}


def _fixture() -> tuple[dict[str, str], dict[str, Any]]:
    raw: dict[str, Any] = {
        "version": 1, "embedding": "plain", "anchors": {}, "spans": {},
        "hashes": {file: {"md5": hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()}
                   for file, text in (("a.sail", FIRST), ("b.sail", SECOND))},
        "functions": {
            "shared": {"function": [
                {"source": _slot("a.sail", FIRST, "function shared(x) = target(x)")},
                {"source": _slot("b.sail", SECOND, "function clause shared(y) = target(y)")}],
                "links": [_link("a.sail", FIRST, "target"), _link("b.sail", SECOND, "target")]},
            "generated": {"function": {"source": "generated() = 0"},
                          "links": [{"type": "function", "id": "generated_link", "file": "", "loc": [1, 2]}]},
        },
        "vals": {"shared": {"val": {"source": _slot("a.sail", FIRST, "val shared : int -> int")}}},
        "types": {"word": {"type": _slot("a.sail", FIRST, "type word = bits(8)")}},
        "registers": {"state": {"register": {"source": _slot("a.sail", FIRST, "register state : int")}}},
        "lets": {"initial": {"let": {"source": _slot("a.sail", FIRST, "let initial = target(0)")}}},
        "mappings": {"spelling": {"mapping": [
            {"source": _slot("a.sail", FIRST, 'ZERO <-> "zero"')},
            {"source": _slot("b.sail", SECOND, 'ONE <-> "one"')}]}}
    }
    files = {"model/model/a.sail": FIRST, "model/model/b.sail": SECOND}
    files[sailbundle.BUNDLE] = json.dumps(raw)
    return files, raw


def _identity(root: Path, raw: dict[str, Any]) -> None:
    # Fixture membership is explicit; ghost.sail remains outside this project.
    listed = [name for name in raw["hashes"]
              if not name.startswith("/") and name not in sailbundle.COMPILER_FILES]
    if (root / "model/model/unhashed.sail").is_file():
        listed.append("unhashed.sail")
    artifact = root / sailbundle.SOURCE_IDENTITY
    artifact.write_bytes(sailbundle.source_identity(root, listed,
                                                    (root / sailbundle.BUNDLE).read_bytes()))


@contextmanager
def _sandbox_tree(files: dict[str, str]) -> Generator[Path]:
    with sandbox_tree({**files, sailbundle.PROJECT_FILE: "fixture project"}) as root:
        _identity(root, json.loads((root / sailbundle.BUNDLE).read_bytes()))
        yield root


def _write_bundle(root: Path, raw: dict[str, Any]) -> None:
    (root / sailbundle.BUNDLE).write_text(json.dumps(raw), encoding="utf-8", newline="")
    _identity(root, raw)


def _call(root: Path, args: list[str]) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with (patch.object(sail_context, "find_root", return_value=root),
          redirect_stdout(stdout), redirect_stderr(stderr)):
        try:
            status = sail_context.main(args)
        except SystemExit as exc:
            status = exc.code if isinstance(exc.code, int) else 1
    return status, stdout.getvalue(), stderr.getvalue()


def _shapes_and_exact_symbols() -> None:
    files, raw = _fixture()
    bundle = sailbundle.Bundle(raw)
    ensure({entry.kind for entry in bundle.declarations()} == set(sailcontext.KINDS),
           "all six emitted declaration kinds must remain available")
    with _sandbox_tree(files) as root:
        with patch.object(sailbundle, "parse", wraps=sailbundle.parse) as parse:
            report = sailcontext.context(root, "symbol", "shared")
            parse.assert_called_once()
        ensure(report["known_symbol"] is True and len(report["matches"]) == 3,
               "exact lookup must preserve the val and both scattered clauses")
        ensure([(hit["kind"], hit["clause"], hit["path"]) for hit in report["matches"]] ==
               [("val", 0, "model/model/a.sail"), ("function", 0, "model/model/a.sail"),
                ("function", 1, "model/model/b.sail")], "source locations determine stable ordering")
        generated = sailcontext.context(root, "symbol", "generated")
        ensure(generated["known_symbol"] is True and not generated["matches"] and
               generated["omitted_matches"]["unlocated"] == 1,
               "generated names must be distinguished from local source results")
        unknown = sailcontext.context(root, "symbol", "Shared")
        ensure(unknown["known_symbol"] is False and not unknown["matches"],
               "exact lookup must be case-sensitive and distinguish unknown names")
        link = sailcontext.context(root, "references", "generated_link")
        ensure(link["known_symbol"] is True and link["omitted_matches"]["unlocated"] == 1 and
               link["coverage"]["unlocated_references"] == 1 and not link["matches"],
               "compiler links with empty filenames must remain explicitly unlocated")


def _ranking_filters_and_omissions() -> None:
    files, raw = _fixture()
    ghost = "function target() = 1"
    raw["functions"]["target"] = {"function": {"source": _slot("ghost.sail", ghost, ghost)},
                                    "links": [_link("ghost.sail", ghost, "target")]}
    files["model/model/ghost.sail"] = ghost
    files[sailbundle.BUNDLE] = json.dumps(raw)
    with _sandbox_tree(files) as root:
        report = sailcontext.context(root, "search", "shared target", kinds=("function",),
                                     exclude=("model/model/b.sail",))
        ensure([hit["symbol"] for hit in report["matches"]] == ["shared"],
               "kind and exact owner exclusion must constrain ranked examples")
        ensure(report["matches"][0]["score"] == 9, "a name word ranks above a source-text word")
        ensure(report["coverage"]["unrecorded_declarations"] == 1 and
               report["omitted_matches"]["unrecorded"] == 1,
               "unrecorded located examples must be counted but never returned as fresh")
        exact = sailcontext.context(root, "symbol", "target")
        ensure(exact["known_symbol"] is True and not exact["matches"] and
               exact["omitted_matches"]["unrecorded"] == 1,
               "an exact unrecorded match must not resemble an unknown name")
        refs = sailcontext.context(root, "references", "target")
        ensure(len(refs["matches"]) == 2 and refs["omitted_matches"]["unrecorded"] == 1,
               "compiler references into unrecorded sources have a separate omission count")
        ensure(report == sailcontext.context(root, "search", "shared target", kinds=("function",),
                                            exclude=("model/model/b.sail",)), "ordering must repeat")


def _byte_locations_and_aliases() -> None:
    files, raw = _fixture()
    raw["functions"]["shared"]["links"][0]["id"] = "compiler_alias"
    files[sailbundle.BUNDLE] = json.dumps(raw)
    with _sandbox_tree(files) as root:
        report = sailcontext.context(root, "references", "compiler_alias")
        hit = report["matches"][0]
        ensure(hit["line"] == 3 and hit["column"] == 22 and hit["end_column"] == 28,
               f"byte locations after non-ASCII text and CRLF must give correct columns: {hit}")
        ensure(hit["excerpt"] == "function shared(x) = target(x)\r",
               "reference excerpts must show the source line, preserving raw bytes")
        ensure(FIRST.encode("utf-8")[hit["start_byte"]:hit["end_byte"]] == b"target",
               "a compiler alias need not equal the source token spelling")
        ensure(hit["source_sha256"] == hashlib.sha256(FIRST.encode("utf-8")).hexdigest(),
               "source identity must use the exact raw bytes")
        ensure(report["bundle_sha256"] == hashlib.sha256((root / sailbundle.BUNDLE).read_bytes()).hexdigest(),
               "the bundle hash must identify the same read that supplied the result")


def _late_reference_window() -> None:
    files, raw = _fixture()
    source = 'function caller() = { let ignored = "' + "café " * 90 + '"; target(0) }'
    data = source.encode("utf-8")
    files["model/model/late.sail"] = source
    raw["hashes"]["late.sail"] = {"md5": hashlib.md5(data, usedforsecurity=False).hexdigest()}
    raw["functions"]["caller"] = {
        "function": {"source": _slot("late.sail", source, source)},
        "links": [_link("late.sail", source, "target")]}
    files[sailbundle.BUNDLE] = json.dumps(raw)
    with _sandbox_tree(files) as root:
        report = sailcontext.context(root, "references", "target", max_chars=256)
        hit = next(hit for hit in report["matches"] if hit["symbol"] == "caller")
        ensure("target(0)" in hit["excerpt"] and len(hit["excerpt"]) <= 256,
               "a bounded reference window must include a late occurrence on a long Unicode line")
        ensure(hit["excerpt_start_byte"] <= hit["start_byte"] < hit["end_byte"] <=
               hit["excerpt_end_byte"] and hit["column"] == source.index("target") + 1,
               "the window and reference must retain exact byte offsets and Unicode columns")
        ensure(hit["excerpt_truncated"] and hit["excerpt_start_byte"] > 0,
               "an omitted line prefix must be explicit even when the remaining suffix fits")
        ensure(data[hit["excerpt_start_byte"]:hit["excerpt_end_byte"]].decode("utf-8") == hit["excerpt"],
               "returned excerpt offsets must identify its exact source bytes through EOF")


def _freshness_all_owners() -> None:
    files, _ = _fixture()
    with _sandbox_tree(files) as root:
        ensure(sailcontext.context(root, "symbol", "shared")["total_matches"] == 3,
               "the initial snapshot must be readable before its bytes change")
        path = root / "model/model/b.sail"
        before = path.stat()
        path.write_bytes(SECOND.replace("target", "edited").encode("utf-8"))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        status, stdout, stderr = _call(root, ["search", "shared", "--exclude", "model/model/b.sail", "--json"])
        ensure(status == 1 and not stdout and "digest differs" in stderr,
               "every recorded owner must be hashed, including excluded unchanged-mtime sources")
        path.unlink()
        status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
        ensure(status == 1 and not stdout and "missing regular source" in stderr,
               "a deleted owner must refuse the complete output")


def _project_sources_omitted_from_md5() -> None:
    files, raw = _fixture()
    source = "function unhashed() = target(1)\n"
    files["model/model/unhashed.sail"] = source
    raw["functions"]["unhashed"] = {
        "function": {"source": _slot("unhashed.sail", source, source.rstrip("\n"))},
        "links": [_link("unhashed.sail", source, "target")]}
    files[sailbundle.BUNDLE] = json.dumps(raw)
    with _sandbox_tree(files) as root:
        report = sailcontext.context(root, "symbol", "unhashed")
        ensure(report["sources_checked"] == 3 and report["total_matches"] == 1 and
               report["matches"][0]["path"] == "model/model/unhashed.sail",
               "a project-selected source without emitted MD5 must be checked and searchable")
        path = root / "model/model/unhashed.sail"
        before = path.stat()
        path.write_bytes(source.replace("target(1)", "target(2)").encode())
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
        ensure(status == 1 and not stdout and "unhashed.sail" in stderr and "digest differs" in stderr,
               "an edit outside the MD5 map must refuse unrelated context with no partial JSON")


def _owner_line_offsets_and_utf8_boundaries() -> None:
    files, raw = _fixture()
    for file, source in (("empty.sail", ""), ("edges.sail", "\n\r\ncafé\n\nlast")):
        files[f"model/model/{file}"] = source
        raw["hashes"][file] = {"md5": hashlib.md5(
            source.encode("utf-8"), usedforsecurity=False).hexdigest()}
    files[sailbundle.BUNDLE] = json.dumps(raw)
    with _sandbox_tree(files) as root:
        _, _, owners = sailcontext._read(root)
        for owner in owners.values():
            expected_lines = (0, *(offset + 1 for offset, byte in enumerate(owner.raw)
                                   if byte == 10))
            ensure(owner.lines == expected_lines, "the line index must include every LF boundary")
            for offset in range(len(owner.raw) + 1):
                begin = owner.raw.rfind(b"\n", 0, offset) + 1
                try:
                    column = len(owner.raw[begin:offset].decode("utf-8")) + 1
                except UnicodeError:
                    try:
                        sailcontext._position(owner, offset)
                    except ValueError as exc:
                        ensure("splits a UTF-8" in str(exc), "split characters need an exact refusal")
                    else:
                        raise RuntimeError("a split UTF-8 character was accepted")
                else:
                    ensure(sailcontext._position(owner, offset) ==
                           (owner.raw.count(b"\n", 0, offset) + 1, column, begin),
                           "empty lines, CRLF, Unicode and EOF must preserve exact positions")


def _unselected_records_are_validated() -> None:
    files, baseline = _fixture()
    with _sandbox_tree(files) as root:
        ensure(not sailcontext.context(root, "symbol", "absent")["matches"],
               "an unknown exact symbol is an empty successful result on valid inputs")
        bad_bundles: list[dict[str, Any]] = []
        raw = json.loads(json.dumps(baseline))
        raw["functions"]["shared"]["function"][0]["source"]["contents"] = "forged source"
        bad_bundles.append(raw)
        raw = json.loads(json.dumps(baseline))
        raw["functions"]["shared"]["function"][1]["source"]["file"] = "../a.sail"
        bad_bundles.append(raw)
        raw = json.loads(json.dumps(baseline))
        raw["functions"]["shared"]["links"][0]["loc"] = [0, 99999]
        bad_bundles.append(raw)
        for raw in bad_bundles:
            _write_bundle(root, raw)
            status, stdout, stderr = _call(root, ["symbol", "absent", "--json"])
            ensure(status == 1 and not stdout and bool(stderr),
                   "unselected declarations and references must be validated on every invocation")
        _write_bundle(root, baseline)
        ensure(not sailcontext.context(root, "symbol", "absent")["matches"],
               "a repaired bundle must be read afresh after earlier refusals")


def _bounds_schema_and_human_output() -> None:
    files, raw = _fixture()
    long_source = "function long() = " + "1 + " * 100 + "0"
    files["model/model/long.sail"] = long_source
    raw["hashes"]["long.sail"] = {"md5": hashlib.md5(long_source.encode(), usedforsecurity=False).hexdigest()}
    raw["functions"]["long"] = {"function": {"source": _slot("long.sail", long_source, long_source)}}
    files[sailbundle.BUNDLE] = json.dumps(raw)
    schema = json.loads((TOOLS / "sail-context.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    with _sandbox_tree(files) as root:
        for operation, query in (("search", "shared"), ("symbol", "long"), ("references", "target")):
            status, stdout, stderr = _call(root, [operation, query, "--limit", "1", "--max-chars", "256", "--json"])
            ensure(status == 0 and not stderr, f"valid JSON query failed: {stderr}")
            report = json.loads(stdout)
            validator.validate(report)
            ensure(report["advisory_only"] and len(report["matches"]) == 1,
                   "machine output must retain the boundary and result bound")
            if operation == "symbol":
                hit = report["matches"][0]
                ensure(hit["excerpt_truncated"] and len(hit["excerpt"]) == 256 and
                       hit["excerpt_end_byte"] == 256, "excerpt bounds identify actual returned text")
            else:
                ensure(report["truncated"] and report["total_matches"] > 1,
                       "omitted eligible results must be explicit")
        status, stdout, stderr = _call(root, ["symbol", "long", "--max-chars", "256"])
        ensure(status == 0 and not stderr and sailcontext.NOTICE in stdout and
               "[excerpt truncated]" in stdout, "human output must state scope and bounds")


def _malformed_bundle_and_locations() -> None:
    files, baseline = _fixture()
    with _sandbox_tree(files) as root:
        bad_bundles: list[dict[str, Any]] = []
        for field, value in (("embedding", "html"), ("version", True), ("functions", [])):
            raw = json.loads(json.dumps(baseline))
            raw[field] = value
            bad_bundles.append(raw)
        for location in ([3, 0, 0, 3, 0, 99999], [3, 0, 4, 3, 0, 2],
                         [1, 0, 7, 1, 0, 8], [True, 0, 0, 1, 0, 3]):
            raw = json.loads(json.dumps(baseline))
            raw["functions"]["shared"]["function"][0]["source"]["loc"] = location
            bad_bundles.append(raw)
        raw = json.loads(json.dumps(baseline))
        raw["functions"]["shared"]["function"][0]["source"]["contents"] = "forged source"
        bad_bundles.append(raw)
        raw = json.loads(json.dumps(baseline))
        raw["functions"]["shared"]["links"][0]["loc"] = [1, "bad"]
        bad_bundles.append(raw)
        for raw in bad_bundles:
            _write_bundle(root, raw)
            status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
            ensure(status == 1 and not stdout and bool(stderr), f"malformed bundle must fail: {raw}")
        for text in ('{"version":1,"version":1}', '{"value":NaN}', '{broken'):
            (root / sailbundle.BUNDLE).write_text(text, encoding="utf-8", newline="")
            status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
            ensure(status == 1 and not stdout and "JSON" in stderr,
                   "duplicate keys, non-JSON numbers and malformed JSON must refuse")


def _unsafe_paths_and_links() -> None:
    files, baseline = _fixture()
    with _sandbox_tree(files) as root:
        for unsafe in ("../a.sail", "/outside/a.sail", "C:/a.sail", "a\\b.sail", "./a.sail", "NUL.sail"):
            raw = json.loads(json.dumps(baseline))
            raw["functions"]["shared"]["function"][0]["source"]["file"] = unsafe
            _write_bundle(root, raw)
            status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
            ensure(status == 1 and not stdout and "unsafe" in stderr,
                   f"unsafe emitted locations must refuse even with valid owners: {unsafe}")
        _write_bundle(root, baseline)

        def linked(path: Path) -> bool:
            return path.name == "a.sail"

        for method in ("is_symlink", "is_junction"):
            with patch.object(Path, method, autospec=True, side_effect=linked):
                status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
            ensure(status == 1 and not stdout and "links and junctions" in stderr,
                   f"{method} owner must be refused before read")


def _input_errors_and_unreadable_sources() -> None:
    files, _ = _fixture()
    with _sandbox_tree(files) as root:
        for args in ([], ["search", ""], ["search", "!"], ["symbol", "x", "--limit", "0"],
                     ["search", "x", "--max-chars", "16001"], ["search", "x", "--kind", "bad"],
                     ["references", "x", "--exclude", "model/model/a.sail"]):
            status, stdout, stderr = _call(root, args)
            ensure(status == 2 and not stdout and bool(stderr), f"invalid selector must be a usage error: {args}")
        status, stdout, stderr = _call(root, ["search", "shared", "--exclude", "model/model/missing.sail", "--json"])
        ensure(status == 1 and not stdout and "not a recorded local owner" in stderr,
               "exclusions must name exact recorded owners")
        (root / "model/model/a.sail").write_bytes(b"\xff")
        status, stdout, stderr = _call(root, ["symbol", "shared", "--json"])
        ensure(status == 1 and not stdout and "digest differs" in stderr, "changed undecodable owners must refuse before output")
        status, stdout, stderr = _call(root, ["--help"])
        ensure(status == 0 and "run.py sail-context" in stdout and "references" in stdout and not stderr,
               "help needs no source reads and must name the complete runnable command")


def cases() -> list[Case]:
    return [Case("declaration-shapes-and-exact-symbols", _shapes_and_exact_symbols),
            Case("ranking-filters-and-omissions", _ranking_filters_and_omissions),
            Case("byte-locations-and-compiler-aliases", _byte_locations_and_aliases),
            Case("late-reference-window", _late_reference_window),
            Case("freshness-all-recorded-owners", _freshness_all_owners),
            Case("project-sources-omitted-from-md5", _project_sources_omitted_from_md5),
            Case("owner-line-offsets-and-utf8-boundaries", _owner_line_offsets_and_utf8_boundaries),
            Case("unselected-records-are-validated", _unselected_records_are_validated),
            Case("bounds-json-schema-and-human-output", _bounds_schema_and_human_output),
            Case("malformed-bundle-and-locations", _malformed_bundle_and_locations),
            Case("unsafe-paths-and-links", _unsafe_paths_and_links),
            Case("input-errors-and-unreadable-sources", _input_errors_and_unreadable_sources)]
