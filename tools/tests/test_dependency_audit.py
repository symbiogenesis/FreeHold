# SPDX-License-Identifier: Apache-2.0
"""A malformed or incomplete OSV response gives no clean advisory verdict."""

from typing import Any

from tests.harness import TOOLS, Case, ensure
from vos import arenaplan_pin
from vos.cli import dependency_audit, release


def query_population() -> None:
    identities = [("PyPI", "package", "1"), ("commit", "", "b" * 40)]
    calls: list[list[dict[str, Any]]] = []

    def query(batch: list[dict[str, Any]]) -> object:
        calls.append(batch)
        if len(calls) == 1:
            return {"results": [{"vulns": [{"id": "OSV-a"}], "next_page_token": "more"}, {}]}
        return {"results": [{"vulns": [{"id": "OSV-b"}]}]}

    result = dependency_audit.advisories(identities, query)
    ensure(result == {identities[0]: ["OSV-a", "OSV-b"], identities[1]: []}
           and calls[1] == [{**calls[0][0], "page_token": "more"}], "lost advisory or continuation")
    for response in ({}, {"results": []}, {"results": [{"vulns": [{"id": ""}]}, {}]}):
        try:
            dependency_audit.advisories(identities, lambda _batch, response=response: response)
        except (TypeError, ValueError):
            continue
        raise AssertionError(f"an incomplete advisory response was accepted: {response}")


def _vendored_revisions() -> None:
    root = TOOLS.parent
    inventory, _ = dependency_audit.collect(root)
    identity = ("commit", "", arenaplan_pin.read(root).revision)
    ensure(arenaplan_pin.MANIFEST in inventory[identity], "missing external ArenaPlan commit")
    ensure("tools/vos/cli/release.py" in inventory["commit", "", release.CYCLONEDX_REVISION],
           "missing CycloneDX schema commit")


def cases() -> list[Case]:
    return [Case("vendored advisory identities", _vendored_revisions),
            Case("exact-query-population-and-pagination", query_population)]
