# SPDX-License-Identifier: Apache-2.0
"""The harness held to its own promises.

The fixture builder is what every mutating-path test stands on, so a broken
promise here is a mystery in every other module; this one makes it the first
thing the runner reports instead. It also keeps the suite non-empty from birth,
which is what lets the runner treat an empty discovery as the failure it is.
"""

import stat
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import call, patch

from tests import host_c
from tests.harness import Case, ensure, sandbox_tree


def _bytes_verbatim() -> None:
    with sandbox_tree({"docs/a.md": "# a\r\nline\n", "b.txt": "b\n"}) as root:
        ensure((root / "docs" / "a.md").read_bytes() == b"# a\r\nline\n",
               "sandbox_tree must write bytes verbatim, newline translation included")
        ensure((root / "b.txt").read_bytes() == b"b\n",
               "sandbox_tree must write every file it was given")


def _index_populated() -> None:
    with sandbox_tree({"x.md": "one\n", "d/y.txt": "two\n"}) as root:
        done = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True,
                              encoding="utf-8", errors="replace", check=False, timeout=60)
        ensure(sorted(done.stdout.split()) == ["d/y.txt", "x.md"],
               f"the index holds {sorted(done.stdout.split())!r}, "
               f"not the two files the tree was given")


def _tree_vanishes() -> None:
    with sandbox_tree({"x.md": "one\n"}) as root:
        kept = root
    ensure(not kept.exists(), "the sandbox tree must vanish with its context, "
                              "git's read-only object files included")


def _listing(admin: Path) -> dict[str, tuple[bytes, int] | None]:
    """Every entry under an administrative directory: a file's bytes and permission
    bits, or None for a directory."""
    found: dict[str, tuple[bytes, int] | None] = {}
    for dirpath, _dirnames, filenames in admin.walk():
        if dirpath != admin:
            found[dirpath.relative_to(admin).as_posix()] = None
        for name in filenames:
            path = dirpath / name
            found[path.relative_to(admin).as_posix()] = (
                path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
    return found


def _administrative_directory_is_what_init_writes() -> None:
    # The fixture writes its cached copy of what `git init` writes rather than starting
    # one per tree. A fresh init beside it must write the same entries and bytes, with
    # `git add` contributing the index and the objects alone.
    with tempfile.TemporaryDirectory(prefix="vos-test-init-") as td:
        fresh = Path(td).resolve()
        done = subprocess.run(["git", "-C", str(fresh), "init", "-q"], capture_output=True,
                              encoding="utf-8", errors="replace", check=False, timeout=60)
        ensure(done.returncode == 0, f"git init failed: {done.stderr.strip()}")
        expected = _listing(fresh / ".git")
    with sandbox_tree({"x.md": "one\n"}) as root:
        written = _listing(root / ".git")
    added = sorted(rel for rel in written.keys() - expected.keys()
                   if rel != "index" and not rel.startswith("objects/"))
    ensure(not added, f"the tree's .git carries entries init and add do not write: {added}")
    kept = {rel: entry for rel, entry in written.items() if rel in expected}
    ensure(kept == expected,
           "the tree's .git differs from a fresh init at "
           f"{sorted(rel for rel in expected if rel not in kept or kept[rel] != expected[rel])}")
    ensure("index" in written and any(rel.startswith("objects/") for rel in written
                                      if rel not in expected),
           "git add wrote no index or object into the tree's .git")


def _ensure_raises() -> None:
    try:
        ensure(False, "expected")
    except AssertionError as err:
        if str(err) != "expected":
            raise AssertionError(f"ensure carried {err!r}, not its own message") from err
        return
    raise AssertionError("ensure(False, ...) must raise")


def _replacement_mutants() -> None:
    specs = [("first", "A", "B", "bad first"), ("second", "B", "C", "bad second")]
    ensure(host_c.replacement_mutants("AB", specs) == [
        ("first", "BB", "bad first"), ("second", "AC", "bad second"),
    ], "each edit must start from the original and keep its label and diagnostic in order")
    for source in ("B", "AAB"):
        try:
            host_c.replacement_mutants(source, specs)
        except AssertionError as error:
            ensure(str(error) == "mutant anchor missing or non-unique (first): 'A'",
                   "a failed edit must identify the label and anchor")
        else:
            raise AssertionError(f"accepted a missing or ambiguous anchor in {source!r}")


def _sanitizer_compiler_preference() -> None:
    scratch = Path("scratch")
    with (
        patch("shutil.which", side_effect=[None, "cc", "gcc"]) as lookup,
        patch.object(host_c, "supports_flags", side_effect=[False, True]) as probe,
    ):
        compiler, flags = host_c.select_sanitizer_compiler(scratch, ("clang", "cc", "gcc"))
    ensure(lookup.call_args_list == [call("clang"), call("cc"), call("gcc")] and compiler == "gcc",
           "compiler selection must skip missing and rejected choices in the caller's order")
    ensure("-pedantic" not in flags and probe.call_args_list == [
        call(name, flags, scratch, name="probe", run=False) for name in ("cc", "gcc")
    ], "the fallback probe must link with the returned flags without running the binary")


def _sanitized_controls_reuse_support_objects() -> None:
    builds: list[list[str]] = []
    runs: list[str] = []

    def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
        if len(argv) > 1:
            builds.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")
        binary = Path(argv[0]).name
        runs.append(binary)
        if binary.startswith("mutant_"):
            return subprocess.CompletedProcess(argv, 1, "", binary.removeprefix("mutant_"))
        return subprocess.CompletedProcess(argv, 0, "passed", "")

    with tempfile.TemporaryDirectory(prefix="vos-c17-controls-") as temporary:
        root = Path(temporary)
        source = root / "source.c"
        source.write_text("original", encoding="utf-8")
        supports = [root / "first.c", root / "second.c"]
        with patch.object(host_c, "_run", side_effect=run):
            host_c.check_c17_controls(
                root, "clang", "gcc", source=source, include_dirs=(root,),
                supporting_sources=supports, binaries=("strict", "sanitized"), success="passed",
                mutants=lambda text: [("first", text + " one", "first"),
                                      ("second", text + " two", "second")], minimum_mutants=2,
            )
        gcc = ["gcc", *host_c.SANITIZER_FLAGS, f"-I{root}"]
        objects = [str(root / f"support_{index}.o") for index in range(len(supports))]
        ensure(builds[0][0] == "clang" and builds[0][-5:-2] == list(map(str, [source, *supports])),
               "the strict C17 build must still compile the original source and support units")
        ensure(builds[1:3] == [[*gcc, "-c", str(support), "-o", obj]
                              for support, obj in zip(supports, objects, strict=True)],
               "each support unit must be compiled once with the GCC sanitizer flags")
        ensure(builds[3:] == [[*gcc, str(root / unit), *objects, "-o", str(root / binary)]
                            for unit, binary in (("source.c", "sanitized"),
                                                 ("mutant_first.c", "mutant_first"),
                                                 ("mutant_second.c", "mutant_second"))],
               "each sanitized executable must link its own primary unit and the same ordered objects")
        ensure(runs == ["strict", "sanitized", "mutant_first", "mutant_second"],
               "both baselines and every mutant must execute independently")


def cases() -> list[Case]:
    return [
        Case("bytes-verbatim", _bytes_verbatim),
        Case("index-populated", _index_populated),
        Case("tree-vanishes", _tree_vanishes),
        Case("administrative-directory-is-what-init-writes",
             _administrative_directory_is_what_init_writes),
        Case("ensure-raises", _ensure_raises),
        Case("replacement-mutants", _replacement_mutants),
        Case("sanitizer-compiler-preference", _sanitizer_compiler_preference),
        Case("sanitized-controls-reuse-support-objects", _sanitized_controls_reuse_support_objects),
    ]
