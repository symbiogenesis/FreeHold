# SPDX-License-Identifier: Apache-2.0
"""Campaign readiness and verified archive reuse, without a compiler or network."""

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ci import boot_target_plan as plan
from tests import test_boot_chain as chain
from tests import test_fanout_ci as workflows
from tests.harness import TOOLS, Case, ensure, sandbox_tree
from tests.test_instrument_route import _commit, _git
from vos import boot_chain as bc
from vos import boot_chain_target as target
from vos.cli import boot_handoff


def _ready(root: Path) -> bool:
    with patch.object(boot_handoff.env, "load", return_value=SimpleNamespace(root=root)):
        return boot_handoff.main(["chain-verify"]) == 0


def _readiness() -> None:
    maximum = plan.maximum_timeout("boot-chain")
    for value in ("0", "12001", "1.5", "-1", "", "999999999999999999999", " 1"):
        try:
            plan.case_timeout(value, maximum)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid case timeout {value!r} was accepted")
    ensure(plan.case_timeout("12000", maximum) == 12000 and plan.case_timeout("00001", maximum) == 1,
           "the timeout is bounded decimal seconds")
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        template, native = base / "template", base / "native"
        chain._checkout(template)
        with chain._staging(template, native):
            target.stage(template, native, Path("ccomp"), [])
            staged = target.verify(template)
            ensure(bool(staged.streams) and bool(staged.images) and _ready(template), "valid staging is ready")
        for label in ("absent", "stale", "incomplete", "historical"):
            root = base / label
            shutil.copytree(template, root)
            if label == "absent":
                shutil.rmtree(root / bc.STAGED)
            elif label == "incomplete":
                (root / bc.IMAGES).unlink()
            elif label == "stale":
                source = root / next(iter(staged.manifest["sources_sha256"]))
                source.write_bytes(source.read_bytes() + b"\n")
            else:
                manifest = root / bc.MANIFEST
                data = json.loads(manifest.read_text(encoding="utf-8"))
                data["compiler_provenance"].pop("toolchain")
                manifest.write_text(json.dumps(data), encoding="utf-8")
            with chain._staging(root, base / f"native-{label}"):
                ensure(not _ready(root), f"{label} staging allocated campaign runners")


def _workflow_dependencies() -> None:
    text = (TOOLS.parent / ".github/workflows/boot-chain-target.yml").read_text(encoding="utf-8")
    jobs = workflows._workflow_jobs(text)
    ensure("ref: ${{ github.sha }}" in jobs["plan"]
           and jobs["plan"].index("Verify requested revision belongs to main")
           < jobs["plan"].index("boot_target_plan.py boot-chain")
           < jobs["plan"].index("Check out the planned revision")
           < jobs["plan"].index("run: python tools/run.py boot-handoff chain-verify"),
           "the plan validates with the dispatching checkout before running requested code")
    ensure(f'run_path("{workflows.REVISION_HELPER}")["verify_candidate"]()' in jobs["plan"],
           "the plan uses the trusted checkout's exact commit guard")
    for name in ("cold-boot", "boot", "watchdog"):
        ensure("    needs: [plan, model]\n" in jobs[name], f"{name} can allocate before readiness")
    for name in ("cold-boot", "boot", "main-die", "watchdog"):
        ensure("CASE_TIMEOUT: ${{ needs.plan.outputs.case_timeout }}" in jobs[name],
               f"{name} does not consume the timeout the plan validated")
    ensure("needs: [plan, model, cold-boot]" in jobs["main-die"]
           and "needs: [plan, model, cold-boot, boot, main-die, watchdog]" in jobs["campaign"]
           and "needs.plan.result == 'success'" in jobs["campaign"],
           "no campaign job runs after a refused plan, including the diagnostic join")
    ensure("format('{0}', inputs.case_timeout)" in text,
           "a zero timeout is sent to readiness, never replaced by the default")
    host = (TOOLS.parent / ".github/workflows/host-gates.yml").read_text(encoding="utf-8")
    block = workflows._workflow_jobs(host)["host-gates-shard"]
    steps = {step.split("\n", 1)[0]: step for step in workflows._step_texts(block)}
    restore = steps["      - name: Restore the actionlint archive"]
    save = steps["      - name: Save the verified actionlint archive"]
    analysis = steps["      - name: Analyze workflows"]
    for step in (restore, save):
        ensure("matrix.platform == 'Ubuntu'" in step and "matrix.shard == 'unpartitioned'" in step
               and "path: ${{ runner.temp }}/toolchains/archives" in step
               and "key: actionlint-archive-${{ steps.actionlint.outputs.identity }}" in step,
               "only Ubuntu's unpartitioned job caches the identified archive, never its binary")
    ensure("github.ref == 'refs/heads/main'" in save and "github.event_name == 'push'" in save
           and '"$UV_PROJECT_ENVIRONMENT/bin/zizmor" --offline' in analysis
           and "sh tools/ci/actionlint.sh" in analysis and "continue-on-error" not in analysis,
           "only main saves, and analyzer failures still decide the job")
    ensure("uv sync --project tools --locked --only-group workflows" in analysis
           and 'pyflakes="$UV_PROJECT_ENVIRONMENT/bin/pyflakes"' in analysis
           and analysis.count('-pyflakes="$pyflakes" || status=1') == 2,
           "both actionlint paths propagate findings from the locked Pyflakes")


def _qualification_groups() -> None:
    expected: dict[str, dict[str, tuple[str, ...]]] = {
        "boot-chain-target": {"plan": ("boot_target_plan",)},
        "boot-crypto-target": {"plan": ("boot_target_plan",)},
        "dependency-qualification": {"join": ("dependency_qualification",)},
        "model-snapshot": {"snapshot": ("sail_runtime_model", "model_debugger_comparison")},
        "sail-support-qualification": {job: ("sail_support_route",) for job in ("build", "import", "join")},
        "wasm-oracle-qualification": {job: ("wasm_oracle_qualification",) for job in ("fresh", "join")},
    }
    for name, consumers in expected.items():
        source = (TOOLS.parent / f".github/workflows/{name}.yml").read_text(encoding="utf-8")
        jobs = workflows._workflow_jobs(source)
        for job, scripts in consumers.items():
            flags = ["--project", "tools", "--locked", "--exact", "--no-dev"]
            if (name, job) == ("wasm-oracle-qualification", "fresh"):
                flags.extend(["--group", "wasm"])
            flags.append("--no-python-downloads")
            for script in scripts:
                command, = (line.partition("uv run ")[2] for step in workflows._step_texts(jobs[job])
                            for line in step.replace("\\\n", " ").splitlines()
                            if f"python tools/ci/{script}.py" in line)
                ensure(shlex.split(command)[:len(flags) + 1] == [*flags, "python"],
                       f"{name}/{job} must install only the locked groups for {script}: {command}")


def _model_spelling_is_advisory() -> None:
    hook = (TOOLS.parent / "model/.pre-commit-config.yaml").read_text(encoding="utf-8")
    spelling = hook.split("      - id: typos\n", 1)[1]
    ensure("entry: /bin/sh tools/ci/model-tool.sh typos" in spelling and "verbose: true" in spelling,
           "normal model hooks print spelling findings through the advisory wrapper")
    if sys.platform != "linux":
        return
    with tempfile.TemporaryDirectory() as temporary:
        executable = Path(temporary) / "bin" / "typos"
        executable.parent.mkdir()
        executable.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit "$SPELLING_STATUS"\n',
                              encoding="utf-8")
        executable.chmod(0o755)
        environment = os.environ | {"UV_PROJECT_ENVIRONMENT": temporary}
        for status, expected in ((0, 0), (2, 0), (1, 1), (127, 127)):
            result = subprocess.run(
                ["sh", str(TOOLS / "ci/model-tool.sh"), "typos", "SPELLING DIAGNOSTIC"],
                capture_output=True, text=True, check=False, timeout=30,
                env=environment | {"SPELLING_STATUS": str(status)})
            ensure(result.returncode == expected and result.stdout.endswith("SPELLING DIAGNOSTIC\n"),
                   f"typos exit {status} must preserve output and return {expected}")


def _plan_revision_guard() -> None:
    text = (TOOLS.parent / ".github/workflows/boot-chain-target.yml").read_text(encoding="utf-8")
    step = next(step for step in workflows._step_texts(workflows._workflow_jobs(text)["plan"])
                if "- name: Verify requested revision belongs to main\n" in step)
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    with sandbox_tree({"README.md": "fixture\n"}) as root:
        _git(root, "config", "user.name", "fixture")
        _git(root, "config", "user.email", "fixture@example.invalid")
        base = _commit(root, {"README.md": "base\n"}, "base")
        helper = workflows.REVISION_HELPER
        tip = _commit(root, {"README.md": "main\n",
                             helper: (TOOLS.parent / helper).read_text(encoding="utf-8")}, "main")
        _git(root, "-c", "tag.gpgSign=false", "tag", "-a", "-m", "not an exact commit", "tagged", tip)
        annotated = _git(root, "rev-parse", "tagged")
        _git(root, "checkout", "--detach", base)
        foreign = _commit(root, {"README.md": "other\n"}, "other")
        for requested, ref, accepted in ((base, "refs/heads/main", True),
                                          (tip, "refs/heads/main", True),
                                          (tip[:8], "refs/heads/main", False),
                                          ("--help", "refs/heads/main", False),
                                          ("f" * 40, "refs/heads/main", False),
                                          (annotated, "refs/heads/main", False),
                                          (foreign, "refs/heads/main", False),
                                          (tip, "refs/heads/other", False)):
            _git(root, "checkout", "--detach", tip)
            environment = dict(os.environ, REQUESTED_REVISION=requested, DISPATCH_REF=ref,
                               DISPATCH_MAIN_SHA=tip)
            result = subprocess.run([sys.executable, "-c", script], cwd=root, env=environment,
                                    capture_output=True, text=True, check=False, timeout=15)
            ensure((result.returncode == 0) is accepted,
                   f"plan revision guard gave another verdict for {requested}/{ref}: {result.stderr}")
            actual = _git(root, "rev-parse", "HEAD")
            ensure(actual == tip, "revision validation executes no requested checkout")


def _older_revision_without_new_helper() -> None:
    text = (TOOLS.parent / ".github/workflows/boot-chain-target.yml").read_text(encoding="utf-8")
    steps = {step.split("\n", 1)[0]: step for step in workflows._step_texts(
        workflows._workflow_jobs(text)["plan"])}
    guard = textwrap.dedent(steps["      - name: Verify requested revision belongs to main"].split(
        "        run: |\n", 1)[1])
    switch = textwrap.dedent(steps["      - name: Check out the planned revision"].split(
        "        run: |\n", 1)[1])
    readiness = shlex.split(steps["      - name: Verify campaign readiness"].split(
        "        run: ", 1)[1].strip())
    with sandbox_tree({"README.md": "fixture\n"}) as root:
        _git(root, "config", "user.name", "fixture")
        _git(root, "config", "user.email", "fixture@example.invalid")
        old = _commit(root, {"tools/run.py":
                              "import sys\nfrom pathlib import Path\n"
                              "if sys.argv[1:] != ['boot-handoff', 'chain-verify']:\n"
                              "    raise SystemExit('wrong handler')\n"
                              "if Path('unready').exists():\n"
                              "    raise SystemExit('staged target requires complete contained compiler provenance')\n"
                              "print('strict fixture accepted')\n",
                              "unready": "historical fixture\n"}, "older supported verifier")
        helper = root / "tools/ci/boot_target_plan.py"
        guard_source = workflows.REVISION_HELPER
        tip = _commit(root, {"tools/ci/boot_target_plan.py": "# new dispatching helper\n",
                             guard_source: (TOOLS.parent / guard_source).read_text(encoding="utf-8")},
                      "dispatcher")
        environment = dict(os.environ, REQUESTED_REVISION=old, DISPATCH_REF="refs/heads/main",
                           DISPATCH_MAIN_SHA=tip)
        checked = subprocess.run([sys.executable, "-c", guard], cwd=root, env=environment,
                                 capture_output=True, text=True, check=False, timeout=15)
        ensure(checked.returncode == 0 and helper.is_file(), "guard keeps the trusted dispatcher")
        output = root / "timeout-output"
        with patch.object(target, "verify", side_effect=AssertionError):
            ensure(plan.main(["boot-chain", "--timeout", "00008",
                              "--github-output", str(output)]) == 0
                   and output.read_text(encoding="utf-8") == "case_timeout=8\n",
                   "trusted timeout validation checks no staged target before switching")
        switched = subprocess.run([sys.executable, "-c", switch], cwd=root, env=environment,
                                  capture_output=True, text=True, check=False, timeout=15)
        ensure(switched.returncode == 0 and not helper.exists(), "old pinned revision lacks the new helper")
        result = subprocess.run([sys.executable, *readiness[1:]], cwd=root, env=environment,
                                capture_output=True, text=True, check=False, timeout=15)
        ensure(result.returncode == 1 and "complete contained compiler provenance" in result.stderr
               and "can't open file" not in result.stderr,
               f"old revision refuses for its real staging reason: {result.stderr}")
        (root / "unready").unlink()
        result = subprocess.run([sys.executable, *readiness[1:]], cwd=root, env=environment,
                                capture_output=True, text=True, check=False, timeout=15)
        ensure(result.returncode == 0 and "strict fixture accepted" in result.stdout,
               "an older ready revision can reach its existing verifier without the new helper")


def _archive_fixture(root: Path) -> tuple[Path, str, dict[str, str]]:
    archive = root / "fixture.tar.gz"
    executable = b'#!/bin/sh\nif [ "${1:-}" = -version ]; then echo 1.7.12; fi\n'
    with tarfile.open(archive, "w:gz") as output:
        member = tarfile.TarInfo("actionlint")
        member.size, member.mode = len(executable), 0o755
        output.addfile(member, io.BytesIO(executable))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    script = root / "actionlint.sh"
    script.write_text(re.sub(r"actionlint_sha=[0-9a-f]{64}", f"actionlint_sha={digest}",
                            (TOOLS / "ci/actionlint.sh").read_text(encoding="utf-8")),
                      encoding="utf-8", newline="\n")
    commands = root / "commands"
    commands.mkdir()
    curl = commands / "curl"
    curl.write_text('#!/bin/sh\nprintf "request\\n" >> "$REQUESTS"\n'
                    'while [ "$1" != --output ]; do shift; done\nshift\n'
                    'if [ "$CURL_MODE" = failed ]; then echo partial > "$1"; exit 22; fi\n'
                    'if [ "$CURL_MODE" = corrupt ]; then echo corrupt > "$1"; exit 0; fi\n'
                    'cp -- "$FIXTURE_ARCHIVE" "$1"\n', encoding="utf-8", newline="\n")
    curl.chmod(0o755)
    environment = dict(os.environ, PATH=f"{commands}{os.pathsep}{os.environ['PATH']}",
                       ACTIONLINT_ROOT=str(root / "toolchains"), FIXTURE_ARCHIVE=str(archive),
                       REQUESTS=str(root / "requests.log"), CURL_MODE="good")
    return script, digest, environment


def _invoke(script: Path, environment: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sh", str(script), "-version"], cwd=script.parent, env=environment,
                          capture_output=True, text=True, check=False, timeout=15)


def _archive_reuse() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        script, digest, environment = _archive_fixture(root)
        first = _invoke(script, environment)
        ensure(first.returncode == 0 and first.stdout.strip() == "1.7.12", first.stderr)
        directory = root / "toolchains"
        for prefix in directory.glob("actionlint_*"):
            shutil.rmtree(prefix)
        reused = _invoke(script, environment | {"CURL_MODE": "failed"})
        ensure(reused.returncode == 0 and (root / "requests.log").read_text().count("request") == 1
               and hashlib.sha256((directory / "archives" / f"{digest}.tar.gz").read_bytes()).hexdigest()
               == digest, f"verified archive reuse reached the network: {reused.stderr}")


def _archive_corruption_and_interruption() -> None:
    for mode in ("good", "failed", "corrupt"):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script, digest, environment = _archive_fixture(root)
            directory = root / "toolchains"
            cached = directory / "archives" / f"{digest}.tar.gz"
            cached.parent.mkdir(parents=True)
            cached.write_bytes(b"untrusted restored bytes")
            result = _invoke(script, environment | {"CURL_MODE": mode})
            ensure((result.returncode == 0) is (mode == "good"),
                   f"corruption was not independently decided: {mode}: {result.stderr}")
            ensure(not list(directory.glob(".actionlint_*.??????")),
                   "failed or successful publication left a temporary stage")
            if mode == "good":
                ensure(hashlib.sha256(cached.read_bytes()).hexdigest() == digest,
                       "corrupt cache was replaced only by verified bytes")
            else:
                ensure(not cached.exists() and not list(directory.glob("actionlint_*")),
                       "failed download or hash verification published an archive or executable")


def cases() -> list[Case]:
    return [Case("strict-staging-readiness", _readiness),
            Case("plan-checks-revision-before-checkout", _plan_revision_guard),
            Case("older-pinned-revision-needs-no-new-helper", _older_revision_without_new_helper),
            Case("workflow-readiness-and-cache-wiring", _workflow_dependencies),
            Case("qualification-dependencies-by-consumer", _qualification_groups),
            Case("model-spelling-is-advisory", _model_spelling_is_advisory),
            Case("verified-archive-reuses-without-network", _archive_reuse, lane="guest"),
            Case("archive-corruption-and-interruption", _archive_corruption_and_interruption,
                 lane="guest")]
