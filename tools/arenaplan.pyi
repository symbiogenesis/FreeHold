# SPDX-License-Identifier: Apache-2.0
"""Native interval batch interface used by the FreeHold planner."""

from collections.abc import Iterable

def place(buffers: Iterable[tuple[int, int, int, int]], capacity: int) -> tuple[int, ...] | None: ...
