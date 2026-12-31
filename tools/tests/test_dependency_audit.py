# SPDX-License-Identifier: Apache-2.0
"""A malformed or incomplete OSV response gives no clean advisory verdict."""

from typing import Any
from unittest.mock import patch

import gitfanout_bootstrap
from cheriasm.pin import verify as verify_cheriasm
from tests.harness import TOOLS, Case, ensure
from vos import arenaplan_pin, corpus, devtools, opam_client
from vos.cli import dependency_audit, release, rtl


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
    inventory, gaps = dependency_audit.collect(root)
    ensure("tools/cheriasm-pin.json" in inventory["commit", "", verify_cheriasm(TOOLS)],
           "missing shared assembler commit")
    ensure("tools/gitfanout-pin.json" in inventory["commit", "", gitfanout_bootstrap.read(root)[0]],
           "missing external GitFanout commit")
    identity = ("commit", "", arenaplan_pin.read(root).revision)
    ensure(arenaplan_pin.MANIFEST in inventory[identity], "missing external ArenaPlan commit")
    proof = ("commit", "", arenaplan_pin.read(root).proof_revision)
    ensure(arenaplan_pin.MANIFEST in inventory[proof], "missing ArenaPlan proof revision")
    ensure("tools/vos/cli/release.py" in inventory["commit", "", release.CYCLONEDX_REVISION],
           "missing CycloneDX schema commit")
    document = devtools.read(root, corpus.read_index(root).indexed)
    for action in document.actions:
        ensure(("commit", "", action.commit) in inventory, f"missing action {action.repository}")
    for review in document.reviews:
        for site in review.owners:
            if site.kind == "pre-commit-rev":
                ensure(("commit", "", review.reviewed[0]) in inventory, f"missing hook {site.key}")
    for pin in opam_client.FROZEN_REPOSITORIES.values():
        ensure(("commit", "", pin.revision) in inventory, f"missing metadata for {pin.project}")
    for directory, revision in dependency_audit._VENDORED.items():
        ensure(directory in gaps and any("manifest sha256:" in entry for entry in inventory["commit", "", revision]),
               f"missing upstream or local identity for {directory}")
    ensure(("commit", "", rtl.VERILATOR_TAGS[rtl.VERILATOR_PIN][1]) in inventory,
           "missing exact Verilator revision")
    for repository, _ in dependency_audit._RELEASES.values():
        ensure(any(name == f"https://github.com/{repository}.git" for _, name, _ in inventory),
               f"missing standalone release {repository}")
    ensure(any((eco, package) == ("npm", "prettier") for eco, package, _ in inventory),
           "missing optional formatting comparison baseline")
    ensure(any(eco == "commit" and "tools/ci/model_hooks.py" in owners
               for (eco, _, _), owners in inventory.items()), "missing formatter commit")


def _stale_review() -> None:
    with patch.object(devtools, "review_findings", return_value=["stale revision"]):
        try:
            dependency_audit.collect(TOOLS.parent)
        except ValueError as exc:
            ensure("stale revision" in str(exc), f"wrong refusal: {exc}")
        else:
            raise AssertionError("accepted a revision that disagrees with live workflows")


def cases() -> list[Case]:
    return [Case("vendored advisory identities", _vendored_revisions),
            Case("stale review blocks inventory", _stale_review),
            Case("exact-query-population-and-pagination", query_population)]
