#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render the upstream PR review snapshot; optionally refresh public GitHub state."""

import argparse
import json
import posixpath
import re
import subprocess
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, NotRequired, TypedDict, cast


class StatusCheck(TypedDict, total=False):
    name: str
    context: str
    status: str
    state: str
    conclusion: str
    detailsUrl: str
    targetUrl: str


class WorkflowRun(TypedDict):
    name: str
    status: str
    conclusion: str | None
    html_url: str


class PullRequest(TypedDict):
    number: int
    title: str
    url: str
    state: str
    isDraft: bool
    mergeable: NotRequired[str]
    reviewDecision: NotRequired[str]
    headRefOid: str
    updatedAt: str
    mergedAt: str | None
    statusCheckRollup: list[StatusCheck]
    workflow_runs: list[WorkflowRun]


class ReviewCandidate(TypedDict):
    id: str
    repository: str
    topic: str
    issue: str | None
    pr: str | None
    benefit: str
    reviewed_head: str | None
    review: str
    next_action: str
    evidence: list[str]
    kind: NotRequired[Literal["backport", "watch", "proposal"]]
    priority: NotRequired[Literal["highest", "high", "medium"]]
    proposed_on: NotRequired[str]


class Snapshot(TypedDict):
    version: int
    author: str
    created_since: str
    reviewed_on: str
    observed_at: str
    items: list[ReviewCandidate]
    pulls: list[PullRequest]


HERE = Path(__file__).resolve().parent
SOURCE = HERE / "snapshot.json"
OUTPUT = HERE.parent / "upstream-prs.md"
PLAN = HERE.parents[2] / "PLAN.md"
PLAN_START = "<!-- upstream-backlog:start -->"
PLAN_END = "<!-- upstream-backlog:end -->"
PLAN_LINK = "../../PLAN.md#upstream-contributions-and-adoption"
PR_VIEW_FIELDS = ("number,title,url,state,isDraft,mergeable,reviewDecision,headRefOid,updatedAt,"
          "mergedAt,statusCheckRollup")
ORIGINAL_IDS = frozenset(str(i) for i in range(1, 16))


def github(*args: str) -> str:
    """Keep native process working directories outside the checkout."""
    with tempfile.TemporaryDirectory(prefix="vos-upstream-prs-") as directory:
        result = subprocess.run(
            ["gh", *args], cwd=directory, capture_output=True, text=True,
            encoding="utf-8", check=True,
        )
    return result.stdout


def validate(snapshot: Snapshot) -> None:
    if snapshot["version"] != 1:
        raise ValueError("unsupported snapshot version")
    ids = [item["id"] for item in snapshot["items"]]
    if len(ids) != len(set(ids)) or not ORIGINAL_IDS.issubset(ids):
        raise ValueError("preserve every original candidate ID exactly once")
    urls = [pull["url"] for pull in snapshot["pulls"]]
    mapped = [item["pr"] for item in snapshot["items"] if item["pr"] is not None]
    if len(urls) != len(set(urls)) or Counter(mapped) != Counter(urls):
        raise ValueError("every captured PR must map to exactly one item")
    for pull in snapshot["pulls"]:
        if pull["state"] not in {"OPEN", "CLOSED", "MERGED"}:
            raise ValueError(f"unknown PR state: {pull['url']}")
    for item in snapshot["items"]:
        if "kind" in item and item["kind"] not in {"backport", "watch", "proposal"}:
            raise ValueError(f"unknown work item kind: {item['id']}")
        if item["id"] in ORIGINAL_IDS and "kind" in item:
            raise ValueError("preserve every original candidate's authored classification")
        if "priority" in item and item["priority"] not in {"highest", "high", "medium"}:
            raise ValueError(f"unknown work item priority: {item['id']}")
        if item.get("kind") == "backport" and item["pr"] is not None:
            raise ValueError("map a submitted backport PR as a separate candidate")
        if item.get("kind") == "watch" and item["pr"] is None:
            raise ValueError("an upstream PR watch item requires a mapped PR")
        if item.get("kind") == "proposal" and item["pr"] is not None:
            raise ValueError("an issue proposal cannot have a mapped PR")


def refresh(snapshot: Snapshot) -> None:
    """Refresh facts, retaining the human review of each explicitly named head."""
    discovered = cast(list[dict[str, object]], json.loads(github(
        "search", "prs", "--author", snapshot["author"], "--created",
        f">={snapshot['created_since']}", "--limit", "100", "--json", "url,repository",
    )))
    if len(discovered) >= 100:
        raise ValueError("discovery reached its limit; narrow or paginate the search")
    repositories = {item["repository"].casefold() for item in snapshot["items"]}
    known_urls = {pull["url"] for pull in snapshot["pulls"]}
    for record in discovered:
        repository = cast(dict[str, str], record["repository"])["nameWithOwner"]
        if repository.casefold() in repositories and record["url"] not in known_urls:
            raise ValueError(f"map this newly discovered upstream PR first: {record['url']}")
    pulls: list[PullRequest] = []
    for previous in snapshot["pulls"]:
        pull = cast(PullRequest, json.loads(github("pr", "view", previous["url"], "--json", PR_VIEW_FIELDS)))
        repository = "/".join(pull["url"].split("/")[3:5])
        response = cast(dict[str, list[dict[str, object]]], json.loads(github(
            "api", f"repos/{repository}/actions/runs", "--method", "GET",
            "-f", f"head_sha={pull['headRefOid']}", "-f", "per_page=100",
        )))
        workflow_runs = response["workflow_runs"]
        if len(workflow_runs) >= 100:
            raise ValueError(f"workflow discovery reached its limit: {pull['url']}")
        pull["workflow_runs"] = [cast(WorkflowRun, {
            key: run[key] for key in ("name", "status", "conclusion", "html_url")
        }) for run in workflow_runs if run["head_sha"] == pull["headRefOid"]]
        pulls.append(pull)
    snapshot["pulls"] = pulls
    snapshot["observed_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    validate(snapshot)


def cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def pull_status(pull: PullRequest) -> str:
    """GitHub can retain the draft flag after a PR merges or closes."""
    if pull["state"] != "OPEN":
        return pull["state"].capitalize()
    status = "Draft" if pull["isDraft"] else "Open"
    blockers = []
    if pull.get("mergeable") == "CONFLICTING":
        blockers.append("merge conflict")
    if pull.get("reviewDecision") == "CHANGES_REQUESTED":
        blockers.append("changes requested")
    return f"{status} ({', '.join(blockers)})" if blockers else status


def pull_review(item: ReviewCandidate, pull: PullRequest) -> list[str]:
    """Keep authored and watched PRs subject to the same evidence presentation."""
    lines = [
        f"<a id=\"upstream-{item['id'].lower()}\"></a>",
        f"### {item['id']}. {item['repository']} #{pull['number']}", "",
        f"[{pull['title']}]({pull['url']}) — **{pull_status(pull)}**.", "",
        f"Current head: `{pull['headRefOid']}`.", "",
    ]
    if "priority" in item:
        lines.extend([f"**Priority:** {item['priority'].capitalize()}.", ""])
    lines.extend([f"**Project benefit:** {item['benefit']}", "",
                  f"**Static review:** {item['review']}", ""])
    if item["reviewed_head"] != pull["headRefOid"]:
        lines.extend(["**Review stale:** the current head differs from the reviewed "
                      f"head `{item['reviewed_head']}`. Re-review the new diff.", ""])
    if pull["mergedAt"] is not None:
        lines.extend([f"Merged: `{pull['mergedAt']}`.", ""])
    lines.extend(["**Public checks:**", ""])
    for check in pull["statusCheckRollup"]:
        name = check.get("name") or check.get("context") or "Unnamed check"
        verdict = check.get("conclusion") or check.get("state") or check.get("status")
        url = check.get("detailsUrl") or check.get("targetUrl")
        label = f"[{cell(name)}]({url})" if url is not None and url else cell(name)
        lines.append(f"- {label}: **{verdict or 'UNKNOWN'}**.")
    if not pull["statusCheckRollup"]:
        lines.append("- No check-run or commit-status result is displayed on the PR.")
    lines.extend(["", "**Actions runs for this head:**", ""])
    for run in pull["workflow_runs"]:
        verdict = run["conclusion"] or run["status"]
        lines.append(f"- [{cell(run['name'])}]({run['html_url']}): **{verdict}**.")
    if not pull["workflow_runs"]:
        lines.append("- No Actions workflow run was found for this head.")
    if item["evidence"]:
        lines.extend(["", "**Additional evidence:**", ""])
        lines.extend(f"- {entry}" for entry in item["evidence"])
    lines.extend(["", f"[Next action in PLAN.md]({PLAN_LINK}).", ""])
    return lines


def plan_links(text: str) -> str:
    """Rebase local Markdown destinations from the evidence document to repo root."""
    def replace(match: re.Match[str]) -> str:
        target = match[2]
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("/"):
            return match[0]
        path, separator, fragment = target.partition("#")
        rebased = posixpath.normpath(posixpath.join("docs/implementation", path))
        if not path:
            rebased = "docs/implementation/upstream-prs.md"
        return match[1] + rebased + separator + fragment + match[3]

    return re.sub(r"(\[[^\]]*\]\()([^\s)]+)(\))", replace, text)


def render_backlog(snapshot: Snapshot) -> str:
    """Generate the sole upstream task list from the captured source records."""
    validate(snapshot)
    pulls = {pull["url"]: pull for pull in snapshot["pulls"]}
    lines = [
        "<!-- Generated by docs/implementation/upstream-prs/render.py from snapshot.json. -->", "",
        f"GitHub status observed **{snapshot['observed_at']}**, for `{snapshot['author']}`.", "",
        "Candidate IDs link to the [review evidence](docs/implementation/upstream-prs.md). "
        "**TBD** means no matching authored PR is recorded. Watches and proposals "
        "retain their classifications; an upstream merge supplies no local qualification.", "",
        "| ID | Upstream / work item | Priority | PR | Status | Next action |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in snapshot["items"]:
        pull = pulls.get(item["pr"] or "")
        link = (f"[#{pull['number']}]({pull['url']})" if pull else
                f"[Reference]({item['issue']})" if item["issue"] is not None else "n/a")
        status = pull_status(pull) if pull else "**TBD**"
        if item.get("kind") == "backport":
            status = "Backport follow-up"
        elif item.get("kind") == "proposal":
            status = "**TBD — issue proposal**"
        elif item.get("kind") == "watch":
            status += " (watch)"
        priority = item["priority"].capitalize() if "priority" in item else "n/a"
        lines.append(f"| [{item['id']}](docs/implementation/upstream-prs.md#upstream-{item['id'].lower()}) | `{item['repository']}` — {cell(item['topic'])} | "
                     f"{priority} | {link} | {status} | {cell(plan_links(item['next_action']))} |")
    return "\n".join(lines) + "\n"


def render_plan(snapshot: Snapshot, text: str) -> str:
    """Replace only the uniquely delimited generated backlog; refuse malformed owners."""
    if text.count(PLAN_START) != 1 or text.count(PLAN_END) != 1:
        raise ValueError("PLAN.md requires one upstream-backlog start/end marker pair")
    before, remainder = text.split(PLAN_START)
    current, after = remainder.split(PLAN_END)
    if (not before.endswith("\n") or not current.startswith("\n")
            or not current.endswith("\n") or not after.startswith("\n")):
        raise ValueError("PLAN.md upstream-backlog markers must occupy their own ordered lines")
    return before + PLAN_START + "\n" + render_backlog(snapshot) + PLAN_END + after


def render(snapshot: Snapshot) -> str:
    validate(snapshot)
    pulls = {pull["url"]: pull for pull in snapshot["pulls"]}
    authored = [pulls[item["pr"]] for item in snapshot["items"]
                if item["pr"] is not None and item.get("kind") != "watch"]
    watched = [pulls[item["pr"]] for item in snapshot["items"]
               if item["pr"] is not None and item.get("kind") == "watch"]
    counts = Counter(pull["state"].lower() for pull in authored)
    watch_counts = Counter(pull["state"].lower() for pull in watched)
    pending = sum(item["pr"] is None and "kind" not in item
                  for item in snapshot["items"])
    backports = sum(item.get("kind") == "backport" for item in snapshot["items"])
    proposals = sum(item.get("kind") == "proposal" for item in snapshot["items"])
    lines = [
        "# Upstream pull request tracker", "",
        "<!-- Generated by upstream-prs/render.py from upstream-prs/snapshot.json. -->", "",
        f"GitHub status observed **{snapshot['observed_at']}**, for `{snapshot['author']}`.", "",
        "This tracker preserves the original candidate numbers and includes the related "
        "CertiRocq Docker CI repair. **TBD** means no matching authored PR is recorded. "
        "GitHub facts retain the observation time above. Upstream-owned PR watches, issue proposals "
        "and backport follow-ups are counted separately from authored submissions.", "",
        "The [merged-upstream review](upstream-merged-review.md) looks backwards at "
        "recent upstream changes, their current local use and opportunities for adoption.", "",
        f"Submitted PRs: **{len(authored)}**; open: **{counts['open']}**; "
        f"merged: **{counts['merged']}**; closed without merge: **{counts['closed']}**; "
        f"candidates marked TBD: **{pending}**; backport follow-ups: **{backports}**; "
        f"issue proposals marked TBD: **{proposals}**.", "",
        f"Upstream PR watches: **{len(watched)}**; open: **{watch_counts['open']}**; "
        f"merged: **{watch_counts['merged']}**; "
        f"closed without merge: **{watch_counts['closed']}**.", "",
        "The review inspected diffs, PR descriptions, public checks and discussion. "
        "Build and test evidence is attributed per entry. An upstream merge does not "
        "establish adoption or qualification of the change in FreeHold. "
        "An absent check result, action-required run, or neutral result is not a passing gate.", "",
        "## Candidate status", "",
        f"The unified [upstream backlog in PLAN.md]({PLAN_LINK}) owns priorities, "
        "status and next actions; this document retains the supporting review evidence.", "",
    ]
    lines.extend(["", "## Unsubmitted candidates and follow-ups", "",
                  "Proposed PRs remain unsubmitted until an authored PR is mapped. "
                  "Backport follow-ups use the upstream release-management process. "
                  "The records below identify project benefit, scope and evidence; "
                  "they supply no implementation or qualification verdict.", ""])
    for item in snapshot["items"]:
        if item["pr"] is not None:
            continue
        lines.extend([f"<a id=\"upstream-{item['id'].lower()}\"></a>",
                      f"### {item['id']}. {item['repository']} — {item['topic']}", ""])
        if "priority" in item:
            lines.extend([f"**Priority:** {item['priority'].capitalize()}.", ""])
        lines.extend([f"**Project benefit:** {item['benefit']}", "",
                      f"**Scope and readiness:** {item['review']}", ""])
        if item["evidence"]:
            lines.extend(["**Evidence and acceptance:**", ""])
            lines.extend(f"- {entry}" for entry in item["evidence"])
            lines.append("")
        lines.extend([f"[Next action in PLAN.md]({PLAN_LINK}).", ""])
    lines.extend(["## Submitted PR review", ""])
    for item in snapshot["items"]:
        if item["pr"] is not None and item.get("kind") != "watch":
            lines.extend(pull_review(item, pulls[item["pr"]]))
    lines.extend(["## Upstream PR watchlist", "",
                  "These upstream-owned PRs are explicitly mapped for adoption or collaboration. "
                  "They do not count as authored submissions.", ""])
    for item in snapshot["items"]:
        if item["pr"] is not None and item.get("kind") == "watch":
            lines.extend(pull_review(item, pulls[item["pr"]]))
    lines.extend([
        "## Maintenance", "",
        "[snapshot.json](upstream-prs/snapshot.json) owns the candidate mapping, "
        "captured GitHub facts and human review notes. Refresh public status with the "
        "configured read-only GitHub CLI queries, then regenerate both this evidence "
        "document and the marked upstream backlog in root PLAN.md, and check:", "",
        "```powershell", "python docs/implementation/upstream-prs/render.py --refresh",
        "python docs/implementation/upstream-prs/render.py --check", "```", "",
        "Discovery is bounded to authored PRs created since the recorded date in listed "
        "upstreams; upstream-owned watch PRs require explicit mappings. Refresh reads "
        "every mapped PR, preserves review notes and flags changed PR heads. Both views "
        "show reported merge conflicts and requests for changes on open PRs. New authored PRs "
        "in a listed upstream stop refresh until their mapping is reviewed. Update the "
        "human review and next action when discussion or evidence changes; "
        "`--check` checks agreement with the captured snapshot, not live GitHub freshness.", "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare without writing or network")
    mode.add_argument("--refresh", action="store_true", help="refresh public GitHub state first")
    args = parser.parse_args()
    try:
        snapshot = cast(Snapshot, json.loads(SOURCE.read_text(encoding="utf-8")))
        plan = PLAN.read_text(encoding="utf-8")
        render_plan(snapshot, plan)  # Refuse a malformed owner before refresh or writes.
        if args.refresh:
            refresh(snapshot)
        expected = render(snapshot)
        expected_plan = render_plan(snapshot, plan)
    except (OSError, ValueError) as exc:
        print(f"FAIL upstream-prs: {exc}")
        return 1
    if args.check:
        stale = []
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != expected:
            stale.append("upstream-prs.md")
        if plan != expected_plan:
            stale.append("PLAN.md upstream backlog")
        if stale:
            print("FAIL upstream-prs: regenerate " + ", ".join(stale) + " from snapshot.json")
            return 1
        print("ok upstream-prs: evidence and PLAN.md backlog match the captured snapshot")
    else:
        if args.refresh:
            SOURCE.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8", newline="\n")
        OUTPUT.write_text(expected, encoding="utf-8", newline="\n")
        PLAN.write_text(expected_plan, encoding="utf-8", newline="\n")
        print(f"wrote {OUTPUT} and {PLAN}'s upstream backlog")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
