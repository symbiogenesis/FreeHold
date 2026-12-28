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


def bulk_environment() -> None:
    contents = (TOOLS.parent / ".github/workflows/model-snapshot.yml").read_text(encoding="utf-8")
    job = workflows._workflow_jobs(contents)["snapshot"]
    step, = (item for item in workflows._step_texts(job) if "sail_runtime_model.py" in item)
    ensure("          UV_PROJECT_ENVIRONMENT: ${{ github.workspace }}/out/venv-linux"
           in workflows._step_block(step, "env"),
           "the bulk comparison must use the production model's checkout-relative Python environment")


def sail_checks() -> None:
    source = (TOOLS.parent / ".github/workflows/sail-runtime-qualification.yml").read_text(encoding="utf-8")
    call, manual = source.split("  workflow_dispatch:", 1)
    ensure(re.findall(r"^      ([a-z_]+):", call, re.MULTILINE) == ["revision"]
           and "options: [runtime, emitter, model-hooks]" in manual and "default: runtime" in manual,
           "dependency qualification can only request the pinned runtime")
    job = workflows._workflow_jobs(source)["qualify"]
    ensure("CHECK: ${{ inputs.check || 'runtime' }}" in job
           and """inputs.check == 'model-hooks' && '["ubuntu-26.04","ubuntu-26.04-arm"]' || '["ubuntu-26.04"]'""" in job,
           "only the formatter comparison needs both architectures")
    steps = workflows._step_texts(job)
    for check, command in (("runtime", "sail_runtime_qualification.py"), ("emitter", "sail_emitter_qualification.py"),
                           ("model-hooks", "model_hook_comparison.py")):
        step, = (item for item in steps if command in item)
        ensure(workflows._step_values(step, "if") == [f"env.CHECK == '{check}'"],
               f"only {check} can run {command}")
    for check in ("runtime", "emitter"):
        upload, = (item for item in steps if f"name: sail-{check}-" in item)
        condition, = workflows._step_values(upload, "if")
        ensure("always() && steps.dispatch.outcome == 'success'" in condition and f"env.CHECK == '{check}'" in condition
               and "${{ github.run_id }}-${{ github.run_attempt }}" in upload,
               f"only a guarded {check} run can publish its own attempt's evidence")


def cases() -> list[Case]:
    return [Case("stable-artifact-rerun-replacement", stable_uploads_replace),
            Case("sail-check-selection", sail_checks),
            Case("bulk-production-environment", bulk_environment)]
