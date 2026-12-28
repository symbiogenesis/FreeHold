# SPDX-License-Identifier: Apache-2.0
"""The offline GitFanout import must match the pinned package."""

from gitfanout.pin import verify
from tests.harness import TOOLS, Case


def cases() -> list[Case]:
    return [Case("offline GitFanout source identity", lambda: verify(TOOLS))]
