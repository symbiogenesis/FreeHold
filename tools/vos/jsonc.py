# SPDX-License-Identifier: Apache-2.0
"""String-aware JSONC loader (supporting `//` and `/* */` comments and trailing commas) matching the Sail emulator's `jsoncons` configuration dialect."""

import json
import re
from pathlib import Path
from typing import cast

from vos.jsonutil import unique_object

type Json = dict[str, Json] | list[Json] | str | int | float | bool | None


# Strings include an unterminated final token, so comment syntax inside one stays
# untouched and json.loads reports the original malformed string. Escapes consume
# exactly one following character, including a newline in invalid input.
_STRING = r'"[^"\\]*(?:\\[\s\S][^"\\]*)*(?:"|\\?$)'
_COMMENTS = re.compile(_STRING + r'|//[^\r\n]*|/\*(?:/|[\s\S]*?(?:\*/|$))')
_TRAILING_COMMAS = re.compile(_STRING + r'|,(?=\s*[}\]])')


def _blank_comment(match: re.Match[str]) -> str:
    token = match.group()
    return token if token.startswith('"') else "\n".join(" " * len(line) for line in token.split("\n"))


def strip_comments(text: str) -> str:
    """Blank comments and trailing commas while retaining every source offset."""
    uncommented = _COMMENTS.sub(_blank_comment, text)
    return _TRAILING_COMMAS.sub(lambda match: " " if match.group() == "," else match.group(),
                                uncommented)


def loads(text: str) -> Json:
    """Decode a configuration snapshot, rejecting repeated names at every depth."""
    return cast("Json", json.loads(strip_comments(text), object_pairs_hook=unique_object))


def load(path: str | Path) -> Json:
    return loads(Path(path).read_text(encoding="utf-8"))
