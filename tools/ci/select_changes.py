# SPDX-License-Identifier: Apache-2.0
"""Select Host CI before allocating shard runners; no third-party imports."""

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vos.ci_scope import is_commit_id, select_changes
from vos.jsonutil import unique_object


def _comparison(root: Path, event_name: str, event: object) -> tuple[str | None, str | None]:
    """Return the comparison base and optional PR source head."""
    match event_name, event:
        case "push", {"before": str(base)}:
            return base, None
        case "pull_request", {"pull_request": {"base": {"sha": before}, "head": {"sha": after}}} if (
                is_commit_id(before) and is_commit_id(after)):
            try:
                result = subprocess.run(["git", "-C", str(root), "merge-base", before, after],
                                        capture_output=True, text=True, check=True, timeout=30)
                return result.stdout.strip(), after
            except (OSError, UnicodeError, subprocess.SubprocessError):
                return None, None
        case _:
            return None, None


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    try:
        event: object = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"),
                                  object_pairs_hook=unique_object)
    except (OSError, ValueError):
        event = None
    event_name = os.environ["GITHUB_EVENT_NAME"]
    revision = os.environ.get("CI_REVISION") or os.environ["GITHUB_SHA"]
    base, head = _comparison(root, event_name, event)
    force_full = event_name not in {"push", "pull_request"} or os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1"
    comparison = select_changes(root, base, revision, comparison_head=head, force_full=force_full)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8", newline="") as output:
        output.writelines(f"{key}={json.dumps(comparison[key])}\n" for key in ("host_full", "model_hooks"))
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8", newline="") as summary:
        summary.write("### CI selection\n\n```json\n" + json.dumps(comparison, indent=2) + "\n```\n")
    print(json.dumps(comparison, indent=2))


if __name__ == "__main__":
    main()
