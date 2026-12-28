# SPDX-License-Identifier: Apache-2.0
"""Read the [Bedrock2 C emission records](../bedrock2-lowering/DIGESTS.md)."""

import re
from pathlib import Path

_ROW = re.compile(r"^\| `([^`]+\.c)` \| `([0-9a-f]{64})` \| (\d+) \| (\d+) \|", re.MULTILINE)


def records(path: Path) -> dict[str, tuple[str, int, int]]:
    result: dict[str, tuple[str, int, int]] = {}
    for name, sha, size, lines in _ROW.findall(path.read_text(encoding="utf-8")):
        if name in result:
            raise ValueError(f"duplicate Bedrock2 digest for {name}")
        result[name] = (sha, int(size), int(lines))
    return result
