# SPDX-License-Identifier: Apache-2.0
"""Read Python source pins and locate their committed Git objects."""

import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from vos.jsonutil import unique_object


def read_pin(path: Path, url: str, required: set[str]) -> tuple[str, dict[str, str]]:
    name = url.rsplit("/", 1)[-1]
    if path.is_symlink() or path.is_junction() or path.parent.is_symlink() or path.parent.is_junction():
        raise ValueError(f"redirected {name} pin: {path}")
    pin = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(pin, dict) or pin.keys() != {"repository", "revision", "files"}
            or pin["repository"] != url):
        raise ValueError(f"invalid {name} pin: {path}")
    revision, files = pin["revision"], pin["files"]
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError(f"expected a full {name} commit ID")
    if not isinstance(files, dict) or not required <= files.keys():
        raise ValueError(f"incomplete {name} manifest: {path}")
    hashes: dict[str, str] = {}
    for module, value in files.items():
        if (not re.fullmatch(r"[a-z_][a-z_0-9]*\.py", module) or ntpath.isreserved(module)
                or not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)):
            raise ValueError(f"invalid {name} file or digest in {path}")
        hashes[module] = value
    return revision, hashes


def git(*args: str) -> bytes:
    executable = shutil.which("git.exe" if sys.platform == "win32" else "git")
    if executable is None or not Path(executable).is_absolute():
        raise ValueError("Git executable must be available on an absolute PATH entry")
    # Git hooks may select a different checkout or object database.
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        env.pop(key, None)
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.run([executable, "--no-replace-objects", *args], check=True, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=120).stdout


def repository(url: str, revision: str, scratch: Path, *, sibling: Path | None = None,
               offline: bool = False) -> Path:
    """Use an explicit clone, an allowed sibling or a temporary bare fetch."""
    prefix = url.rsplit("/", 1)[-1].upper()
    if configured := os.environ.get(f"{prefix}_REPO", ""):
        return Path(configured)
    if sibling is not None and (sibling / ".git").exists():
        try:
            git("-C", str(sibling), "cat-file", "-e", revision)
        except subprocess.CalledProcessError:
            pass  # The local clone may predate this revision.
        else:
            return sibling
    if offline or os.environ.get(f"{prefix}_OFFLINE") == "1":
        raise ValueError(f"set {prefix}_REPO to a local checkout containing {revision}")
    repo = scratch / "git"
    git("clone", "--bare", "--depth=1", "--no-tags", f"--revision={revision}", "--", url, str(repo))
    return repo
