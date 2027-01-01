# SPDX-License-Identifier: Apache-2.0
"""Pinned ordinary Markdown link validation; project assurance stays at its caller."""

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from vos import jsonutil, pinned_binary

VERSION = "0.25.0"
BASE = f"https://github.com/lycheeverse/lychee/releases/download/lychee-v{VERSION}"


@dataclass(frozen=True)
class Asset(pinned_binary.Asset):
    name = "Lychee"


ASSETS: dict[str, Asset] = {
    "windows": Asset("x86_64-pc-windows-msvc",
                     "2fb4987acfcd1c29a94bc094ef778614fc794707a839ceb519a842388e548b6e",
                     "7df858fb992fc995432e2cf2164867d74da3ec0484cc4104e48f2b239ea958a0"),
    "linux-x64": Asset("x86_64-unknown-linux-gnu",
                       "740b9737c542a8fb3f78e1c56542b72963b510c7183c2af15730d6f050d6481f",
                       "31d7da1cbb7ecfc3485a990b7d9c2a18c386342667997f6c0ea11a37de501ca8"),
    "linux-arm64": Asset("aarch64-unknown-linux-gnu",
                         "1efac07014185d7e4b14e7f06348648694ecad6b52dcd0fe2478201773d70d8b",
                         "47710d6b6115bbbf20cb8a2eb1f938f8ed037d0017b39ddf96731165fabf03fd"),
}


def asset_for(system: str, machine: str) -> Asset:
    return Asset.for_platform(ASSETS, system, machine)


def executable() -> Path:
    return Asset.install(ASSETS, version=VERSION, base_url=BASE,
                         archive_prefix="lychee", nested=True)


def findings(root: Path, names: list[str], gitlinks: dict[str, str]) -> list[str]:
    """Validate explicit indexed inputs, including hidden and Git-ignored paths."""
    if not names:
        raise ValueError("the index carries no Markdown document to validate")
    inputs = [(root / name).resolve(strict=True) for name in names]
    if any("\n" in str(path) or "\r" in str(path) for path in inputs):
        raise ValueError("Lychee's line-delimited input inventory cannot represent a newline in a path")
    # A gitlink names a tracked repository even when its contents are not populated.
    # Only its root is exempt; a nonexistent child must still be diagnosed.
    exclusions = [part for name in sorted(gitlinks)
                  for part in ("--exclude", "^" + re.escape((root / name).as_uri()) + r"/?(?:#.*)?$")]
    # An explicit empty configuration prevents ambient/user exclusions or preprocessors.
    threads = str(min(8, os.process_cpu_count() or 1))
    command = [str(executable()), "--config", os.devnull,
               "--offline", "--include-fragments", "--no-progress", "--no-ignore",
               "--hidden", "--cache=false", "--threads", threads, "--format", "json",
               *exclusions, "--files-from", "-"]
    done = subprocess.run(command, cwd=root, input="\n".join(str(path) for path in inputs) + "\n",
                          capture_output=True, text=True, encoding="utf-8", check=False,
                          timeout=120)
    return read_result(root, done.returncode, done.stdout, done.stderr)


def read_result(root: Path, code: int, output: str, error: str) -> list[str]:
    """Accept only a complete structured success or a reported link finding."""
    if code not in {0, 2}:
        raise ValueError(f"Lychee exited {code}: {(error or output).strip()[:500]}")
    data = json.loads(output, object_pairs_hook=jsonutil.unique_object)
    if not isinstance(data, dict) or not isinstance(data.get("error_map"), dict):
        raise TypeError("Lychee returned no error map")
    results: list[str] = []
    for source, entries in data["error_map"].items():
        if not isinstance(source, str) or not isinstance(entries, list):
            raise TypeError("Lychee returned an invalid source diagnostic")
        path = Path(source)
        label = path.relative_to(root).as_posix() if path.is_relative_to(root) else source
        for item in entries:
            if not isinstance(item, dict):
                raise TypeError("Lychee returned an invalid link diagnostic")
            status, span, url = item.get("status"), item.get("span"), item.get("url")
            if (not isinstance(status, dict) or not isinstance(status.get("text"), str)
                    or not isinstance(span, dict) or type(span.get("line")) is not int
                    or not isinstance(url, str)):
                raise ValueError("Lychee returned an incomplete link diagnostic")
            results.append(f"{label}:{span['line']} {url}: {status['text']}")
    if (type(data.get("errors")) is not int or data["errors"] != len(results)
            or (code == 0) != (not results)):
        raise ValueError("Lychee's exit status and diagnostic counts disagree")
    return sorted(results)
