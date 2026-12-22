# SPDX-License-Identifier: Apache-2.0
"""The corpus parse, held to the promises every rule stands on.

Every check reads documents through `vos.corpus`, so a fence-pairing or offset
defect here changes what all eighteen groups see with no local symptom. These
cases pin the parse at its own altitude: `_read` for the per-document machinery,
`load` over sandbox trees for the index-membership rules, and the refusals that
must stay refusals. The parse-level cases go through `_read` deliberately: it is
the unit under test, and reaching it through `load` would need a git tree per
string.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import corpus as corpus_mod
from vos.corpus import HEADING_RE, Document, slug
from vos.register import REGISTER, read_register


def _doc(text: str, name: str = "docs/x.md") -> Document:
    """One document parsed from a string, byte-for-byte as written."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "x.md"
        path.write_text(text, encoding="utf-8", newline="")
        return corpus_mod._read(path, name)


def _git(root: Path, *args: str, payload: bytes | None = None) -> str:
    """git in a sandbox, with stdin passed as bytes: a text-mode pipe would
    CRLF-translate the payload on this host, and `update-index --index-info`
    then reads every path with a trailing CR and ignores it."""
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                          input=payload, check=False, timeout=60)
    if done.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} exited {done.returncode}: "
                           f"{done.stderr.decode('utf-8', errors='replace').strip()}")
    return done.stdout.decode("utf-8", errors="replace")


def _fence_toggles() -> None:
    doc = _doc("a\n```\nb\n```\nc\n")
    ensure(doc.fenced == [False, True, True, True, False],
           f"a fence spans its markers and the lines between: {doc.fenced!r}")


def _fence_indented_marker_toggles() -> None:
    doc = _doc("a\n   ```\nb\n ```\nc\n")
    ensure(doc.fenced == [False, True, True, True, False],
           f"up to three spaces may indent a fence: {doc.fenced!r}")


def _fence_delimiter_semantics() -> None:
    samples = [
        ("````md\n```\n# hidden\n`````\n# visible\n",
         [True, True, True, True, False]),
        ("~~~md\n```\n# hidden\n~~~~\n# visible\n",
         [True, True, True, True, False]),
        ("```\n```info\n# hidden\n``` \t\n# visible\n",
         [True, True, True, True, False]),
        ("```invalid`info\n# visible\n", [False, False]),
    ]
    for text, expected in samples:
        actual = _doc(text).fenced
        ensure(actual == expected, f"fences in {text!r}: {actual}, wanted {expected}")


def _container_and_indented_code_are_examples() -> None:
    for text, expected in (
            ("    ```\n    # hidden\n# visible\n", [True, True, False]),
            ("\t```\n\t# hidden\n# visible\n", [True, True, False]),
            ("> ```\n> # hidden\n> ```\n# visible\n", [True, True, True, False]),
            ("- ~~~\n  # hidden\n  ~~~\n# visible\n", [True, True, True, False]),
            ("1. ```\n   # hidden\n   ```\n# visible\n", [True, True, True, False]),
            ("before\n\n    # hidden\n\n# visible\n", [False, False, True, False, False])):
        doc = _doc(text)
        ensure(doc.fenced == expected,
               f"CommonMark code regions in {text!r}: {doc.fenced}, wanted {expected}")
        ensure(doc.headings == [(len(expected) - 1, "visible")],
               f"code examples must not declare headings: {doc.headings!r}")
        ensure(corpus_mod.fence_lines(doc.lines) == doc.fenced,
               "the standalone fence API must share the document's syntax")


def _code_regions_do_not_declare_anchors_or_ids() -> None:
    text = ('## §1. Goals\n\n    **R-01-001** MUST: example\n'
            '    · Accept: example\n    · Trace: CJ-T\n'
            '    <a id="hidden"></a>\n\n'
            '> ~~~\n> <a id="quoted-example"></a>\n> ~~~\n\n'
            '**R-01-002** MUST: real\n· Accept: real\n· Trace: CJ-T\n'
            '<a id="visible"></a>\n')
    doc = _doc(text, REGISTER)
    corpus = corpus_mod.Corpus(Path(), [doc], {}, [REGISTER])
    register = read_register(corpus)
    ensure(register.ids == ["R-01-002"], "code examples cannot become normative obligations")
    ensure(doc.targets == {"1-goals", "visible"},
           f"displayed anchors cannot become reference targets: {doc.targets!r}")
    ensure(len(corpus.buried) == 2, "both indented and container code anchors remain reported")


def _headings_follow_markdown_structure() -> None:
    text = ('Setext title\n===\n\n> ## 5. Quoted ###\n\n- ### List heading\n\n'
            '<div>\n# HTML text\n</div>\n\n## [Linked][ref]\n\n[ref]: target.md\n')
    with sandbox_tree({"docs/x.md": text}) as root:
        corpus = corpus_mod.load(root)
        doc = corpus.by_name["docs/x.md"]
        ensure(doc.headings == [(0, "Setext title"), (3, "5. Quoted"),
                                (5, "List heading"), (11, "[Linked][ref]")],
               f"token source maps and heading contents must agree: {doc.headings!r}")
        ensure(doc.targets == {"setext-title", "5-quoted", "list-heading", "linkedref"},
               f"generic targets use actual Markdown headings and existing slug policy: {doc.targets!r}")
        ensure("html-text" not in doc.targets,
               "text in an HTML block does not declare a heading target")


def _markdown_source_maps_preserve_raw_offsets() -> None:
    text = '> ~~~\r\n> example\r\n> ~~~\r\n\r\n## Visible ###\r\n'
    doc = _doc(text)
    ensure(doc.raw == text, "parsing must never normalize source bytes")
    ensure(doc.starts == [0, 7, 18, 25, 27, 43],
           f"offsets retain each CRLF byte: {doc.starts!r}")
    ensure(doc.fenced == [True, True, True, False, False]
           and doc.headings == [(4, "Visible")],
           "normalized parser line maps must address the original source lines")
    ensure(doc.at(text.index("Visible")) == 5,
           "a heading source map and a raw character offset must identify the same line")


def _structural_parse_matches_complete_markdown() -> None:
    from markdown_it import MarkdownIt

    complete = MarkdownIt("commonmark", {"html": True}).enable("table")
    samples = ["", "# [link](target) *emphasis* `code` &amp; ###\n",
               "heading [ref]\n===\n\n[ref]: /target\n",
               "> 1. ~~~text\n>    # hidden\n>    ~~~\n\n> ## visible\n",
               "| column |\n| --- |\n| [link](target) |\n\n# visible\n",
               "<div>\n# hidden\n</div>\n\n# visible\n",
               "before\n\n    # hidden\n\n## visible\n",
               "- ## heading\n\n  ```\n  # hidden\n  ```\n",
               "# broken [link](\n\n~~~\n# unclosed example\n",
               "# \x00 Unicode é [a][a]\n\n[a]: target\n"]
    for sample in samples:
        for newline in ("\n", "\r\n"):
            text = sample.replace("\n", newline)
            doc = _doc(text)
            normalized = "\n".join(line.removesuffix("\r") for line in doc.lines)
            tokens = complete.parse(normalized)
            masks = [False] * len(doc.lines)
            headings: list[tuple[int, str]] = []
            for index, token in enumerate(tokens):
                if token.type in {"fence", "code_block"} and token.map is not None:
                    start, end = token.map
                    masks[start:end] = [True] * (end - start)
                elif token.type == "heading_open" and token.map is not None:
                    headings.append((token.map[0], tokens[index + 1].content))
            ensure(doc.fenced == masks and doc.headings == headings,
                   f"block-only parsing changed complete-parser structural facts: {text!r}")


def _launcher_import_does_not_require_parser() -> None:
    code = "import sys; sys.path.insert(0, sys.argv[1]); from vos import corpus; corpus.find_root()"
    done = subprocess.run([sys.executable, "-S", "-c", code, str(TOOLS)],
                          capture_output=True, text=True, check=False, timeout=30)
    ensure(done.returncode == 0,
           f"root discovery must run before third-party dependencies are available: {done.stderr}")


def _mutant_defers_only_unused_structure() -> None:
    files = {"edit.md": "# Changed\n", "unused.md": "Title\n===\n\n    example\n",
             "anchors.md": '# Anchor\n<a id="here"></a>\n~~~\n<a id="hidden"></a>\n'}
    with sandbox_tree(files) as root:
        eager = corpus_mod.load(root)
        with patch.object(corpus_mod, "_syntax", wraps=corpus_mod._syntax) as parse:
            mutant = corpus_mod.load(root, mutated_markdown=frozenset({"edit.md"}))
            ensure(parse.call_count == 2 and mutant.buried == eager.buried,
                   "the edited document and anchor owners require immediate parsing")
            unused = mutant.by_name["unused.md"]
            ensure(unused.raw == files["unused.md"] and parse.call_count == 2,
                   "reading raw input should not force an unused structural parse")
            (root / "unused.md").write_bytes(b"Other\n===\n\n    example\n")
            for doc in mutant.docs:
                prior = eager.by_name[doc.name]
                ensure((doc.targets, doc.headings, doc.fenced, doc.starts) ==
                       (prior.targets, prior.headings, prior.fenced, prior.starts),
                       f"deferred syntax changed the original snapshot for {doc.name}")
            ensure(parse.call_count == len(files), "each document must parse exactly once")
        again = corpus_mod.load(root, mutated_markdown=frozenset({"edit.md"}))
        ensure(again.by_name["unused.md"].targets == {"other"},
               "a new invocation must see new bytes even at the same size")


def _mutant_keeps_eager_refusals() -> None:
    with sandbox_tree({"edit.md": "ordinary\n", "other.md": "ordinary\n"}) as root:
        edited = frozenset({"edit.md"})
        for name, data in (("edit.md", b"first\r# heading\n"), ("other.md", b"\xff")):
            path = root / name
            path.write_bytes(data)
            errors = []
            for changed in (frozenset(), edited):
                try:
                    corpus_mod.load(root, mutated_markdown=changed)
                except RuntimeError as exc:
                    errors.append(str(exc))
            ensure(len(errors) == 2 and errors[0] == errors[1] and name in errors[0],
                   f"the same malformed input must fail both loads: {errors}")
            path.write_bytes(b"ordinary\n")


def _mutant_worker_only_defers_markdown_cases() -> None:
    from vos.cli.selftest import Sandbox

    probe = ("import json, sys\n"
             "def main(**kwargs):\n"
             "    print(json.dumps([sys.argv[1:], kwargs]))\n")
    with sandbox_tree({"tools/check.py": probe}) as root:
        box = Sandbox(root, root.parent)
        box.touched.update({"one.md", "two words.md"})
        code, out, _ = box.check(only_rule="K-01")
        ensure(code == 0 and json.loads(out[0]) == [
            ["--only-rule", "K-01"], {"mutated_markdown": sorted(box.touched)}],
            f"targeted worker lost its changed document names: {out}")
        code, out, _ = box.check()
        ensure(code == 0 and json.loads(out[0]) == [[], {}],
               f"survivors require a complete fresh parse: {out}")
        box.touched.add("tools/check.py")
        code, out, _ = box.check(only_rule="K-01")
        ensure(code == 0 and json.loads(out[0]) == [["--only-rule", "K-01"], {}],
               f"a changed parser must have no deferred inputs: {out}")


def _fenced_register_entries_are_examples() -> None:
    text = ("## §1. Goals\n~~~\n**R-01-001** MUST: example\n"
            "· Accept: example\n· Trace: CJ-T\n~~~\n"
            "**R-01-002** MUST: real\n· Accept: real\n· Trace: CJ-T\n")
    doc = _doc(text, REGISTER)
    corpus = corpus_mod.Corpus(Path(), [doc], {}, [REGISTER])
    register = read_register(corpus)
    ensure(register.ids == ["R-01-002"], f"example counted as an obligation: {register.ids}")
    ensure(register.per_section == {"1": 1}, "fenced obligations cannot inflate coverage")


def _fence_unclosed_runs_to_eof() -> None:
    doc = _doc("a\n```\nb\nc\n")
    ensure(doc.fenced == [False, True, True, True],
           f"an unclosed fence displays to the end of the file: {doc.fenced!r}")


def _slug_shape() -> None:
    got = slug("Build & Run `check.py` <em>Now</em>")
    ensure(got == "build-run-checkpy-now",
           f"tags and backticks vanish, punctuation vanishes, spaces hyphenate: {got!r}")
    ensure(slug("A  B") == "a-b", "a whitespace run hyphenates once")


def _heading_and_bookmark_targets() -> None:
    text = '# Title\n\n## 5. Things\n\nBody. <a id="r-05-001"></a>\n'
    with sandbox_tree({"docs/x.md": text}) as root:
        corpus = corpus_mod.load(root)
        doc = corpus.by_name["docs/x.md"]
        ensure("5-things" in doc.targets, "a heading's slug is a link target")
        ensure("r-05-001" in doc.targets, "a declared anchor is a link target")


def _line_of_bisect() -> None:
    doc = _doc("ab\r\ncd\ne")
    ensure(doc.lines == ["ab", "cd", "e"], f"CR is stripped from lines: {doc.lines!r}")
    ensure(doc.starts == [0, 4, 7], f"offsets count the CRLF terminator: {doc.starts!r}")
    # every offset resolves to the line containing it, terminators included
    ensure([doc.line_of(o) for o in (0, 1, 3, 4, 6, 7)] == [0, 0, 0, 1, 1, 2],
           "line_of must bisect offsets to their containing line")
    ensure(doc.at(7) == 3, "at() is the 1-based line a person visits")


def _unfenced_walk() -> None:
    doc = _doc("# One\n```\n# Two\n```\n# Three\n")
    got = [(i, m.group(1)) for i, m in doc.unfenced("# ", HEADING_RE)]
    ensure(got == [(0, "One"), (4, "Three")],
           f"unfenced yields each undisplayed match with its line index: {got!r}")


def _merge_conflict_one_document() -> None:
    with sandbox_tree({"docs/a.md": '# A\n\n<a id="one"></a>\n'}) as root:
        listing = _git(root, "ls-files", "--stage")
        mode, sha, _rest = listing.split(maxsplit=2)
        # a real unmerged state: the stage-0 entry out, one entry per stage 1..3
        info = ("0 " + "0" * 40 + "\tdocs/a.md\n"
                + "".join(f"{mode} {sha} {n}\tdocs/a.md\n" for n in (1, 2, 3)))
        _git(root, "update-index", "--index-info", payload=info.encode("utf-8"))
        staged = _git(root, "ls-files", "--stage")
        ensure(staged.count("docs/a.md") == 3,
               f"precondition: the index must list the path once per stage:\n{staged}")

        corpus = corpus_mod.load(root)
        ensure([d.name for d in corpus.docs] == ["docs/a.md"],
               f"an unmerged path is one document, not one per stage: "
               f"{[d.name for d in corpus.docs]!r}")
        ensure(corpus.declared_twice == [],
               f"one document read once declares its anchor once: "
               f"{corpus.declared_twice!r}")
        ensure("docs/a.md" not in corpus.indexed,
               "an unmerged file cannot supply a stage-zero blob")
        ensure(corpus_mod.staged_bytes(root, "docs/a.md") is None,
               "the membership must agree with Git's stage-zero blob lookup")
        ensure(corpus_mod.staged_blobs(root, ["docs/a.md"]) == {"docs/a.md": None},
               "a batch cannot read a conflict stage as the stage-zero blob")


def _deleted_but_indexed_dropped() -> None:
    with sandbox_tree({"docs/a.md": "# A\n", "docs/b.md": "# B\n"}) as root:
        (root / "docs" / "b.md").unlink()
        index = corpus_mod.read_index(root)
        ensure(index.files == ("docs/a.md", "docs/b.md"),
               "index membership is independent of working-tree deletions")
        corpus = corpus_mod.load(root)
        ensure("docs/b.md" not in corpus.by_name,
               "a deleted-but-indexed document is dropped, not read")
        ensure("docs/b.md" not in corpus.tracked,
               "the tracked list drops it too, so no rule opens a ghost")
        ensure(corpus.indexed == {"docs/a.md", "docs/b.md"},
               "the index still carries a working-tree deletion")
        ensure("docs/a.md" in corpus.by_name, "its neighbours stay in the corpus")


def _indexed_files_exclude_gitlinks_and_untracked_files() -> None:
    with sandbox_tree({"docs/a.md": "# A\n"}) as root:
        (root / "untracked.txt").write_text("untracked", encoding="utf-8")
        # A gitlink's commit need not be available in this checkout.
        _git(root, "update-index", "--add", "--cacheinfo",
             "160000", "1" * 40, "upstream/example")
        corpus = corpus_mod.load(root)
        ensure(corpus.indexed == {"docs/a.md"},
               f"only stage-zero files supply indexed bytes: {corpus.indexed}")
        ensure(corpus.gitlinks == {"upstream/example": "1" * 40},
               "gitlink membership remains separate and checkout-independent")


def _index_is_independent_of_document_bytes_and_refreshes() -> None:
    with sandbox_tree({"docs/a.md": "# A\n"}) as root:
        (root / "docs" / "a.md").write_bytes(b"\xff")
        first = corpus_mod.read_index(root)
        ensure(first.files == ("docs/a.md",) and first.indexed == {"docs/a.md"},
               "index-only callers do not require readable document contents")
        (root / "docs" / "b.md").write_text("# B\n", encoding="utf-8")
        _git(root, "add", "docs/b.md")
        second = corpus_mod.read_index(root)
        ensure(second.files == ("docs/a.md", "docs/b.md"),
               "a fresh index read observes files staged between calls")
        ensure(first.files == ("docs/a.md",), "the earlier reading stays independent")


def _index_preserves_unicode_line_separators() -> None:
    names = [f"docs/a{separator}b.md" for separator in ("\u0085", "\u2028", "\u2029")]
    files = dict.fromkeys(names, "# A\n")
    with sandbox_tree(files) as root:
        index = corpus_mod.read_index(root)
        ensure(index.files == tuple(names) and index.indexed == set(names),
               f"line separators inside a path are not index-record delimiters: {index}")
        corpus = corpus_mod.load(root)
        ensure(corpus.tracked == names and set(corpus.by_name) == set(names),
               "each Unicode-separator Markdown path stays readable in the corpus")
        ensure(all(corpus.by_name[name].raw == files[name] for name in names),
               "a document is opened through the exact path Git indexed")


def _staged_batch_preserves_bytes_and_refreshes() -> None:
    with sandbox_tree({".gitattributes": "* -text\n", "docs/a.md": "# A\n"}) as root:
        bodies = {"binary.dat": b"\0\xff\r\nnot a header\0",
                  "space and \u00e9.txt": b"before\r\nafter\r\n", "empty.txt": b""}
        for name, body in bodies.items():
            (root / name).write_bytes(body)
        _git(root, "add", "--", *bodies)
        _git(root, "update-index", "--add", "--cacheinfo",
             "160000", "1" * 40, "upstream/example")
        (root / "binary.dat").unlink()
        paths = [*bodies, "absent.txt", "upstream/example", "binary.dat"]
        expected = {**bodies, "absent.txt": None, "upstream/example": None}
        ensure(corpus_mod.staged_blobs(root, paths) == expected,
               "a batch preserves binary/CRLF/empty blobs and missing-file semantics")
        ensure(corpus_mod.staged_bytes(root, "binary.dat") == bodies["binary.dat"],
               "a single read also uses the index after working-tree deletion")
        (root / "empty.txt").write_bytes(b"new\0bytes")
        _git(root, "add", "empty.txt")
        ensure(corpus_mod.staged_blobs(root, ["empty.txt"]) == {"empty.txt": b"new\0bytes"},
               "a later batch observes newly staged bytes without a path cache")
        ensure(corpus_mod.staged_blobs(root, []) == {}, "an empty request reads nothing")


def _batch_framing_refuses_incomplete_output() -> None:
    name = "space\nand tab\there"
    request = f":0:{name}".encode()
    body = b"first\0second\nthird\r\n"
    header = b"a" * 40 + b" blob " + str(len(body)).encode() + b"\0"
    encoded = header + body + b"\0"
    ensure(corpus_mod.batch_blobs(encoded, {name: request}) == {name: body},
           "only header framing uses NUL; payload bytes and path delimiters survive")
    ensure(corpus_mod.batch_blobs(request + b" missing\0", {name: request}) == {name: None},
           "a missing name with line separators is one response")
    ensure(corpus_mod.batch_blobs(encoded, {name: b"a" * 40}) == {name: body},
           "a matching full object ID reads the same bytes")
    for bad in (b"", header, encoded[:-1], encoded + b"extra",
                b"wrong missing\0", b"wrong submodule\0", b"a blob -1\0",
                b"a blob nope\0", b"invalid blob 0\0\0", b"a" * 40 + b" typo 0\0\0"):
        try:
            corpus_mod.batch_blobs(bad, {name: request})
        except RuntimeError:
            continue
        raise AssertionError(f"malformed batch output was accepted: {bad!r}")


def _batch_failure_stops_the_read() -> None:
    failure = subprocess.CompletedProcess([], 128, b":0:present missing\0", b"broken index")
    with patch.object(corpus_mod.subprocess, "run", return_value=failure) as run:
        try:
            corpus_mod.staged_blobs(TOOLS.parent, ["present", "missing"])
        except RuntimeError as err:
            ensure("broken index" in str(err) and run.call_count == 1,
                   "one failed batch reports Git's diagnostic without reading another index")
            return
        raise AssertionError("a failed Git command cannot report absent files")


def _non_utf8_names_the_document() -> None:
    with sandbox_tree({"docs/a.md": "# A\n"}) as root:
        (root / "docs" / "bad.md").write_bytes(b"# \xff\n")
        _git(root, "add", "-A")
        try:
            corpus_mod.load(root)
        except RuntimeError as err:
            ensure("docs/bad.md is not valid UTF-8" in str(err),
                   f"the error must name the document, not just offsets: {err}")
            return
        raise AssertionError("a non-UTF-8 tracked document must stop the load")


# The load and the staged-blob read, in a child of their own. Run here rather than
# in this process because the environment that points the parse at a checkout is
# process-global and the runner runs modules in a pool: an override set in-process is
# set for every module reading the real corpus beside it. A child is also the honest
# shape, being exactly what a lane runs when it runs `python3 tools/check.py`.
_PROBE = (
    "import json, sys;"
    "from pathlib import Path;"
    "from vos import corpus;"
    "root = Path(sys.argv[1]);"
    "loaded = corpus.load(root);"
    "print(json.dumps({'docs': [d.name for d in loaded.docs],"
    " 'targets': sorted(loaded.by_name['docs/a.md'].targets),"
    " 'blob': (corpus.staged_bytes(root, 'docs/a.md') or b'').decode('utf-8')}))"
)


def _probe(root: Path, admin: Path | None) -> tuple[int, str, str]:
    environment: dict[str, str] = {**os.environ, "PYTHONPATH": str(TOOLS)}
    if admin is None:
        environment.pop("VOS_GIT_DIR", None)
    else:
        environment["VOS_GIT_DIR"] = str(admin)
    argv: list[str] = [sys.executable, "-c", _PROBE, str(root)]
    done = subprocess.run(argv, capture_output=True, encoding="utf-8",
                          errors="replace", check=False, timeout=120,
                          env=environment)
    return done.returncode, done.stdout, done.stderr


def _reads_a_checkout_git_cannot_find_by_itself() -> None:
    """The lane condition, reproduced here rather than only inside WSL.

    A linked worktree created by the host's git holds a Windows path in its `.git`
    file, so inside the guest git standing in that tree finds no repository at all and
    exits 128. This parse is the one every rule reads the corpus through, so without
    the translation `vos.proofenv` already owns, a whole run of the checker in a lane ends
    in a traceback rather than in a verdict. The condition is *git cannot resolve the
    repository from the tree, and the environment can name it*, which needs no WSL to
    stand up: the administrative directory is moved out of the checkout and named
    through the same override a lane's translation answers with.
    """
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        base = Path(td).resolve()
        work, admin = base / "work", base / "admin"
        (work / "docs").mkdir(parents=True)
        body = '# A\n\n<a id="one"></a>\n'
        (work / "docs" / "a.md").write_text(body, encoding="utf-8", newline="")
        _git(work, "init", "-q")
        _git(work, "add", "-A")
        (work / ".git").rename(admin)

        code, _, said = _probe(work, None)
        ensure(code != 0 and "not a git repository" in said,
               f"precondition: with the administrative directory moved out of the "
               f"tree, git must not resolve this checkout on its own, got "
               f"{code} and {said[-200:]!r}")

        code, printed, said = _probe(work, admin)
        ensure(code == 0,
               f"the parse must reach the named directory, got {code} and "
               f"{said[-400:]!r}")
        answered = json.loads(printed)
        ensure(answered["docs"] == ["docs/a.md"],
               f"the corpus loads the tracked document, got {answered['docs']}")
        ensure("one" in answered["targets"],
               f"the document is parsed and not merely listed, got "
               f"{answered['targets']}")
        ensure(answered["blob"] == body,
               f"the staged blob is read through it too, got {answered['blob']!r}")


def _find_root_refuses_outside_a_checkout() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        try:
            corpus_mod.find_root(Path(td))
        except SystemExit as err:
            ensure("no repository root above" in str(err),
                   f"the refusal names what was expected: {err}")
            return
        raise AssertionError("find_root outside a checkout must refuse, not answer")


def cases() -> list[Case]:
    return [
        Case("fence-toggles", _fence_toggles),
        Case("fence-indented-marker-toggles", _fence_indented_marker_toggles),
        Case("fence-delimiter-semantics", _fence_delimiter_semantics),
        Case("container-and-indented-code-are-examples", _container_and_indented_code_are_examples),
        Case("code-regions-do-not-declare-anchors-or-ids", _code_regions_do_not_declare_anchors_or_ids),
        Case("headings-follow-markdown-structure", _headings_follow_markdown_structure),
        Case("markdown-source-maps-preserve-raw-offsets", _markdown_source_maps_preserve_raw_offsets),
        Case("structural-parse-matches-complete-markdown", _structural_parse_matches_complete_markdown),
        Case("mutant-defers-only-unused-structure", _mutant_defers_only_unused_structure),
        Case("mutant-keeps-eager-refusals", _mutant_keeps_eager_refusals),
        Case("mutant-worker-only-defers-markdown-cases", _mutant_worker_only_defers_markdown_cases),
        Case("launcher-import-does-not-require-parser", _launcher_import_does_not_require_parser),
        Case("fenced-register-entries-are-examples", _fenced_register_entries_are_examples),
        Case("fence-unclosed-runs-to-eof", _fence_unclosed_runs_to_eof),
        Case("slug-shape", _slug_shape),
        Case("heading-and-bookmark-targets", _heading_and_bookmark_targets),
        Case("line-of-bisect", _line_of_bisect),
        Case("unfenced-walk", _unfenced_walk),
        Case("merge-conflict-one-document", _merge_conflict_one_document),
        Case("deleted-but-indexed-dropped", _deleted_but_indexed_dropped),
        Case("indexed-files-exclude-gitlinks-and-untracked-files",
             _indexed_files_exclude_gitlinks_and_untracked_files),
        Case("index-independent-of-document-bytes-and-refreshes",
             _index_is_independent_of_document_bytes_and_refreshes),
        Case("index-preserves-unicode-line-separators",
             _index_preserves_unicode_line_separators),
        Case("staged-batch-preserves-bytes-and-refreshes",
             _staged_batch_preserves_bytes_and_refreshes),
        Case("batch-framing-refuses-incomplete-output", _batch_framing_refuses_incomplete_output),
        Case("batch-failure-stops-the-read", _batch_failure_stops_the_read),
        Case("non-utf8-names-the-document", _non_utf8_names_the_document),
        Case("reads-a-checkout-git-cannot-find",
             _reads_a_checkout_git_cannot_find_by_itself),
        Case("find-root-refusal", _find_root_refuses_outside_a_checkout),
    ]
