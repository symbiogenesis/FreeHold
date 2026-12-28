# SPDX-License-Identifier: Apache-2.0
"""Journal publication with atomic replacement and duplicate-key refusal."""

import json
import os
import sys
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import cast


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def read_json(path: Path) -> dict[str, object]:
    if path.is_symlink() or path.is_junction() or not path.is_file():
        raise ValueError(f"expected an ordinary JSON file: {path}")
    result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if type(result) is not dict:
        raise ValueError(f"expected a JSON object: {path}")
    return cast(dict[str, object], result)


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.is_junction():
        raise ValueError(f"journal must not redirect: {path}")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.",
                                     delete=False, delete_on_close=False) as stream:
        pending = Path(stream.name)
    try:
        with pending.open("w", encoding="utf-8", newline="\n") as out:
            json.dump(value, out, indent=2, sort_keys=True, allow_nan=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        pending.replace(path)
        if sys.platform != "win32":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except BaseException:
        with suppress(OSError):
            pending.unlink(missing_ok=True)
        raise
