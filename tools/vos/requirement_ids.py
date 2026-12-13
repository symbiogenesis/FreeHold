# SPDX-License-Identifier: Apache-2.0
"""Requirement identifiers shared by the register and proof citation readers."""

import re

# Alphabetic suffixes can grow without renumbering permanent requirement IDs.
# Numeric -n suffixes belong to repeated prose bookmarks, never to an ID.
REQ_ID_PATTERN = r"R-\d\d-\d+[a-z]*"
REQ_TOKEN_RE = re.compile(REQ_ID_PATTERN)
