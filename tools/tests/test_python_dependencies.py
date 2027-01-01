# SPDX-License-Identifier: Apache-2.0
"""Source-only Python dependency discovery follows independent import fixtures."""

import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import python_dependencies as dependencies


def _write(root: Path, name: str, source: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8", newline="")


def _refused(action: Callable[[], object], phrase: str) -> None:
    try:
        action()
    except (ValueError, OSError) as error:
        ensure(phrase in str(error), f"wrong dependency refusal: {error}")
        return
    raise AssertionError(f"dependency discovery accepted {phrase}")


def _transitive_imports() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-python-dependencies-") as temporary:
        root = Path(temporary).resolve()
        files = {
            "tools/start.py": "import vos.worker\n",
            "tools/vos/__init__.py": "from . import initialized\n",
            "tools/vos/initialized.py": "raise RuntimeError('never execute')\n",
            "tools/vos/worker.py": "import json\nfrom .nested import Child\n"
                                   "def later():\n    from . import helper\n"
                                   "if False:\n    import vos.conditional\n",
            "tools/vos/helper.py": "from . import worker\n",
            "tools/vos/conditional.py": "",
            "tools/vos/nested/__init__.py": "from .child import Child\n",
            "tools/vos/nested/child.py": "class Child:\n    pass\n",
            "tools/vos/unrelated.py": "not valid Python !\n",
        }
        for name, text in files.items():
            _write(root, name, text)
        expected = tuple(sorted(set(files) - {"tools/vos/unrelated.py"}))
        ensure(dependencies.sources(root, ("tools/start.py",)) == expected,
               "transitive imports, initializers, cycles and conditional imports differ")
        ensure(dependencies.sources(root, ("tools/vos/helper.py", "tools/start.py")) == expected,
               "multiple entry points must deduplicate deterministically")
        _write(root, "tools/start.py", "lazy import vos.worker\n")
        _write(root, "tools/vos/worker.py", files["tools/vos/worker.py"].replace(
            "from .nested import Child", "lazy from .nested import Child"))
        ensure(dependencies.sources(root, ("tools/start.py",)) == expected,
               "deferring imports must preserve every direct and transitive source binding")
        (root / "tools/vos/nested/child.py").unlink()
        _refused(lambda: dependencies.sources(root, ("tools/start.py",)), "vos.nested.child")


def _exports_and_changed_edges() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-python-edges-") as temporary:
        root = Path(temporary).resolve()
        _write(root, "tools/vos/__init__.py", "Handler = int\ndef dispatch():\n    pass\n")
        _write(root, "tools/vos/start.py", "from . import Handler, dispatch\n")
        before = dependencies.sources(root, ("tools/vos/start.py",))
        ensure(before == ("tools/vos/__init__.py", "tools/vos/start.py"),
               "real exported values must not be mistaken for missing modules")
        _write(root, "tools/vos/helper.py", "")
        _write(root, "tools/vos/start.py", "from . import helper\n")
        ensure("tools/vos/helper.py" in dependencies.sources(root, ("tools/vos/start.py",)),
               "a new import edge must join the current checkout's closure")
        (root / "tools/vos/helper.py").unlink()
        _refused(lambda: dependencies.sources(root, ("tools/vos/start.py",)), "vos.helper")
        _write(root, "tools/vos/__init__.py", "helper: int\n")
        _write(root, "tools/vos/helper.py", "value = 1\n")
        ensure("tools/vos/helper.py" in dependencies.sources(root, ("tools/vos/start.py",)),
               "annotation-only package names must resolve to actual helper modules")
        (root / "tools/vos/helper.py").unlink()
        _refused(lambda: dependencies.sources(root, ("tools/vos/start.py",)), "vos.helper")
        _write(root, "tools/vos/__init__.py", "helper: int\nhelper = 1\n")
        ensure(dependencies.sources(root, ("tools/vos/start.py",)) == before,
               "an actual assignment after an annotation supplies an exported value")
        _write(root, "tools/vos/__init__.py", "")
        _write(root, "tools/vos/start.py", "def later():\n    helper = 1\nfrom . import helper\n")
        _refused(lambda: dependencies.sources(root, ("tools/vos/start.py",)), "vos.helper")


def _refusals() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-python-refusals-") as temporary:
        root = Path(temporary).resolve()
        _write(root, "tools/vos/__init__.py", "")
        entry = "tools/vos/start.py"
        _write(root, entry, "import vos.missing\n")
        _refused(lambda: dependencies.sources(root, (entry,)), "vos.missing")
        for text, phrase in (("from .missing import value\n", "vos.missing"),
                             ("from ... import outside\n", "escapes"),
                             ("from . import *\n", "wildcard"),
                             ("def broken(\n", "invalid Python")):
            _write(root, entry, text)
            _refused(lambda: dependencies.sources(root, (entry,)), phrase)
        _refused(lambda: dependencies.sources(root, ("tools/vos/absent.py",)), "entry point")
        _refused(lambda: dependencies.sources(root, ("../outside.py",)), "entry point")
        _refused(lambda: dependencies.sources(root, ()), "at least one")
        _write(root, entry, "")
        read = Path.read_bytes

        def unreadable(path: Path) -> bytes:
            if path == root / entry:
                raise PermissionError("fixture unreadable Python source")
            return read(path)

        with patch.object(Path, "read_bytes", unreadable):
            _refused(lambda: dependencies.sources(root, (entry,)), "unreadable")


def _redirects_refuse() -> None:
    with (tempfile.TemporaryDirectory(prefix="vos-python-links-") as temporary,
          tempfile.TemporaryDirectory(prefix="vos-python-outside-") as external):
        root, outside = Path(temporary).resolve(), Path(external).resolve()
        _write(root, "tools/vos/__init__.py", "")
        _write(root, "tools/vos/start.py", "from . import helper\n")
        target = outside / "helper.py"
        target.write_text("value = 1\n", encoding="utf-8")
        (root / "tools/vos/helper.py").symlink_to(target)
        _refused(lambda: dependencies.sources(root, ("tools/vos/start.py",)), "within tools")


def _same_size_and_mtime_invalidation() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-python-cache-") as temporary:
        root = Path(temporary).resolve()
        _write(root, "tools/vos/__init__.py", "")
        _write(root, "tools/vos/alpha.py", "")
        _write(root, "tools/vos/bravo.py", "")
        start_before = "from . import alpha\n"
        start_after = "from . import bravo\n"
        ensure(len(start_before.encode("utf-8")) == len(start_after.encode("utf-8")),
               "fixture imports must retain identical byte length")
        _write(root, "tools/vos/start.py", start_before)
        start = root / "tools/vos/start.py"
        start_stat = start.stat()
        ensure(dependencies.sources(root, ("tools/vos/start.py",))
               == ("tools/vos/__init__.py", "tools/vos/alpha.py", "tools/vos/start.py"),
               "initial import resolves only the initially imported module")

        # Rewrite start.py with identical byte length and preserved timestamps.
        _write(root, "tools/vos/start.py", start_after)
        os.utime(start, ns=(start_stat.st_atime_ns, start_stat.st_mtime_ns))
        ensure(dependencies.sources(root, ("tools/vos/start.py",))
               == ("tools/vos/__init__.py", "tools/vos/bravo.py", "tools/vos/start.py"),
               "same-size same-mtime edit must invalidate memoized parse and reflect changed import edge")

        # Also verify same-size same-mtime invalidation on runtime bindings in __init__.py.
        init_before = "export_a = 1\n"
        init_after = "export_b = 1\n"
        ensure(len(init_before.encode("utf-8")) == len(init_after.encode("utf-8")),
               "fixture exports must retain identical byte length")
        _write(root, "tools/vos/__init__.py", init_before)
        _write(root, "tools/vos/check_export.py", "from . import export_a\n")
        init = root / "tools/vos/__init__.py"
        init_stat = init.stat()
        ensure(dependencies.sources(root, ("tools/vos/check_export.py",))
               == ("tools/vos/__init__.py", "tools/vos/check_export.py"),
               "initial runtime binding satisfies from-import")
        _write(root, "tools/vos/__init__.py", init_after)
        os.utime(init, ns=(init_stat.st_atime_ns, init_stat.st_mtime_ns))
        _refused(lambda: dependencies.sources(root, ("tools/vos/check_export.py",)), "vos.export_a")


def cases() -> list[Case]:
    return [Case("transitive lexical imports without execution", _transitive_imports),
            Case("bound exports and current import edges", _exports_and_changed_edges),
            Case("missing unreadable and malformed inputs refuse", _refusals),
            Case("same-size same-mtime edits invalidate parse memoization", _same_size_and_mtime_invalidation),
            Case("redirected source paths refuse", _redirects_refuse, lane="guest")]
