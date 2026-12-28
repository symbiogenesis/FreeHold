# SPDX-License-Identifier: Apache-2.0
"""Standalone evidence routes retain usable artifact identities after reruns."""

import re

from tests import test_fanout_ci as workflows
from tests.harness import TOOLS, Case, ensure


def stable_uploads_replace() -> None:
    for name, prefixes in (("model-snapshot", ("model-snapshot", "model-debugger", "model-bulk")),
                           ("openssl-qualification", ("openssl-qualification",))):
        contents = (TOOLS.parent / f".github/workflows/{name}.yml").read_text(encoding="utf-8")
        uploads = [step for job in workflows._workflow_jobs(contents).values()
                   for step in workflows._step_texts(job) if "uses: actions/upload-artifact@" in step]
        ensure(len(uploads) == len(prefixes), f"{name} retains each evidence artifact")
        seen: set[str] = set()
        for step in uploads:
            settings = workflows._step_block(step, "with")
            ensure(any(re.fullmatch(r"          overwrite: true", line) for line in settings),
                   f"{name}'s stable artifact name otherwise collides on rerun")
            artifact, = (line.removeprefix("          name: ") for line in settings
                         if line.startswith("          name: "))
            prefix, = (value for value in prefixes if artifact.startswith(value + "-"))
            ensure(prefix not in seen and "github.run_attempt" not in artifact,
                   f"{name} keeps the artifact name its consumers use")
            if name == "model-snapshot":
                ensure(artifact == prefix + "-${{ env.TESTED_REVISION }}-${{ runner.arch }}",
                       "snapshot comparison artifacts must bind the same revision and architecture")
            seen.add(prefix)


def cases() -> list[Case]:
    return [Case("stable-artifact-rerun-replacement", stable_uploads_replace)]
