#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare a private CertiRocq switch or its amd64 Docker image from reviewed metadata."""

import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tarfile
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from ci import bootstrap_guest as guest  # noqa: E402 (also checks the Python release)
from ci import oracle_archives  # noqa: E402
from vos import compiler_component, env, gallina, jsonutil, opam_client, receipts  # noqa: E402

LOCK = TOOLS / "opam/certirocq.lock"
REPOSITORIES = opam_client.ROCQ_REPOSITORIES
MAKEFILE = TOOLS / "wasm-oracle/certirocq.mk"
# Both recipes place the make fragment beside the private opam root. Keep
# opam's existing sandbox wrappers and the exported package recipes intact.
BUILD_HOOK = ('[["env" "MAKEFILES=%{root}%/../certirocq.mk" "ORACLE_JOBS=%{jobs}%"] '
              f'{{name = "rocq-certirocq" & version = "{gallina.CERTIROCQ_VERSION}"}}]')


def parallel_build() -> bool:
    """Only hosted qualification requests the package-specific build settings."""
    return os.environ.get("ORACLE_BUILD") == "parallel"


def recipe(candidate: bool, replay: Path | None = None) -> tuple[str, tuple[tuple[str, ...], ...]]:
    """Keep the transitive refresh separate from the qualified switch and its lock."""
    if replay is not None and not candidate:
        raise ValueError("an oracle candidate export cannot replace the qualified lock")
    ocaml = gallina.ORACLE_REFRESH_OCAML if candidate else gallina.ORACLE_OCAML_VERSION
    switch = gallina.oracle_candidate_switch(ocaml) if candidate else gallina.ORACLE_SWITCH
    if candidate and replay is None:
        return switch, gallina.oracle_candidate_build(ocaml)
    return switch, (
        ("opam", "switch", "create", switch, "--repos=rocq-released,default",
         "--empty", "--no-switch", "-y"),
        ("opam", "switch", "import", str(replay or LOCK), f"--switch={switch}", "-y"),
        ("opam", "switch", "set-invariant", f"--switch={switch}", "--no-action",
         f"ocaml-base-compiler.{ocaml}", "-y"),
    )


def check_export(export: str, metadata: str, candidate: bool) -> None:
    """Check package versions and the installed recipe against the selected boundary."""
    if candidate:
        snapshot = export
        expected = {f"ocaml-base-compiler.{gallina.ORACLE_REFRESH_OCAML}",
                    f"rocq-core.{gallina.ORACLE_ROCQ_VERSION}", f"ocamlfind.{env.OCAMLFIND_VERSION}",
                    f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}", *gallina.ORACLE_REFRESH_PACKAGES}
        if missing := expected.difference(compiler_component.installed(export)):
            raise ValueError(f"missing oracle candidate packages: {sorted(missing)}")
    else:
        snapshot = LOCK.read_text(encoding="utf-8")
        if not compiler_component.matches_oracle_snapshot(export, snapshot):
            raise ValueError("oracle switch differs from the qualified snapshot")
    if not compiler_component.matches_installed_oracle(metadata, snapshot, gallina.CERTIROCQ_VERSION):
        raise ValueError("installed CertiRocq recipe differs from the selected snapshot")


def replay_input(root: Path) -> Path:
    """Recover the successful candidate export at its recorded digest."""
    switch, _ = recipe(True)
    record = json.loads((root / f"{switch}.json").read_bytes(), object_pairs_hook=jsonutil.unique_object)
    export = root / f"{switch}.export"
    verify_candidate(root, record, export)
    return export


def verify_candidate(root: Path, record: object, export: Path) -> None:
    """Bind the build's recipe and repository identities to the actual candidate export."""
    switch, steps = recipe(True)
    repositories = opam_client.frozen_manifest(root / "opam-repositories", REPOSITORIES)
    if (not isinstance(record, dict) or record.get("schema") != 1 or record.get("candidate") is not True
            or record.get("opam_sha256") not in {digest for _, digest in opam_client.OPAM_HASHES.values()}
            or record.get("lock_sha256") is not None or record.get("repositories") != repositories
            or record.get("switch") != switch or record.get("recipe") != [list(step) for step in steps]
            or record.get("export_sha256") != receipts.digest(export)):
        raise ValueError("candidate export differs from its build receipt")


def _client(binary: Path, opam: Path) -> None:
    opam_client.install(binary, platform.machine())
    jobs = env.worker_jobs(2048, label="oracle")
    for key in ("OPAMSWITCH", "OPAM_SWITCH_PREFIX", "OPAMFAKE", "OPAMDRYRUN"):
        os.environ.pop(key, None)
    os.environ.update(OPAMROOT=str(opam), OPAMJOBS=str(jobs), OPAMYES="1",
                      PATH=str(binary.parent) + os.pathsep + os.environ.get("PATH", ""))


def _export(switch: str, path: Path) -> tuple[str, ...]:
    return ("opam", "switch", "export", "--full", "--freeze", f"--switch={switch}", str(path))


def projected_replay(root: Path) -> None:
    """Resolve the build recipe in isolation, then import its proposed lock from scratch.

    Only the [hosted join](wasm_oracle_qualification.py#join) can establish that this
    input equals the independent real build's export on the same architecture.
    """
    switch, steps = recipe(True)
    export = root / f"{switch}.export"
    replay = root / "replay"
    if export.exists() or export.is_symlink() or replay.exists() or replay.is_symlink():
        raise ValueError("projected replay needs a fresh input and an empty root")
    with (TemporaryDirectory(dir=root, prefix="resolve-") as directory,
          (root / "projection.log").open("w", encoding="utf-8") as log):
        scratch = Path(directory)
        opam = scratch / "opam"
        original_path = os.environ["PATH"]
        try:
            _client(scratch / "bin/opam", opam)
            guest.initialize_repositories(opam, log, scratch / "opam-repositories", REPOSITORIES)
            for step in steps:
                guest.run((*step, "--fake"), log)
            guest.run(_export(switch, export), log, declining=True)
        finally:
            os.environ["PATH"] = original_path
            os.environ.pop("OPAMROOT", None)
    native(guest.prepare_root(replay), True, export)


def native(root: Path, candidate: bool, replay: Path | None = None) -> None:
    switch, steps = recipe(candidate, replay)
    opam = root / ("opam-candidate" if candidate else "opam-oracle")
    if replay is not None and (opam.exists() or replay.resolve().is_relative_to(root)):
        raise ValueError("candidate replay requires an independent empty opam root")
    snapshot = replay if candidate else LOCK
    input_digest = receipts.digest(snapshot) if snapshot is not None else None
    binary = root / "bin/opam"
    activation = root / f"{switch}.sh"
    receipt = root / f"{switch}.json"
    export = root / f"{switch}.export"
    for path in (activation, receipt, export):
        path.unlink(missing_ok=True)
    _client(binary, opam)
    with (root / f"{switch}.log").open("w", encoding="utf-8") as log:
        how, repositories = guest.initialize_repositories(opam, log, root / "opam-repositories",
                                                         REPOSITORIES)
        oracle_archives.prepare(opam / "download-cache", root / "opam-repositories")
        makefile_digest = None
        with ExitStack() as cleanup:
            if parallel_build():
                include = root / MAKEFILE.name
                makefile_digest = receipts.digest(MAKEFILE)
                with receipts.atomic_path(include) as pending:
                    shutil.copyfile(MAKEFILE, pending)
                for phase in ("build", "install"):
                    option = f"wrap-{phase}-commands"
                    guest.run(("opam", "option", "--global", f"{option}+={BUILD_HOOK}"), log)
                    cleanup.callback(guest.run, ("opam", "option", "--global", f"{option}-={BUILD_HOOK}"), log)
            guest.install_switch(steps, log)
            if makefile_digest is not None and receipts.digest(root / MAKEFILE.name) != makefile_digest:
                raise ValueError("CertiRocq build settings changed during installation")
        guest.run(_export(switch, export), log, declining=True)
    metadata = (opam / switch / ".opam-switch/packages"
                / f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}" / "opam")
    if snapshot is not None and input_digest != receipts.digest(snapshot):
        raise ValueError("oracle snapshot changed during installation")
    if replay is not None and receipts.digest(export) != input_digest:
        raise ValueError("independent candidate re-export differs from its input")
    check_export(export.read_text(encoding="utf-8"), metadata.read_text(encoding="utf-8"), candidate)
    receipts.write(receipt, {"schema": 1, "switch": switch, "candidate": candidate,
                             "opam_sha256": receipts.digest(binary), "action": how,
                             "jobs": int(os.environ["OPAMJOBS"]),
                             "makefile_sha256": makefile_digest,
                             "repositories": repositories, "recipe": steps,
                             "lock_sha256": input_digest,
                             "export_sha256": receipts.digest(export),
                             "installed_recipe_sha256": receipts.digest(metadata)})
    with receipts.atomic_path(activation) as pending:
        pending.write_text(f"export OPAMROOT={shlex.quote(str(opam))}\n"
                           f"export PATH={shlex.quote(str(binary.parent))}:\"$PATH\"\n"
                           f'eval "$(opam env --switch={shlex.quote(switch)} --set-switch)"\n',
                           encoding="utf-8", newline="\n")
    print(f"ok {switch} installed, activate with . {shlex.quote(str(activation))}")


def _docker_member(member: tarfile.TarInfo) -> tarfile.TarInfo:
    """Normalize host metadata so fresh downloads of identical files reuse a layer."""
    if not (member.isfile() or member.isdir()):
        raise ValueError(f"indirect Docker input: {member.name}")
    mode = 0o755 if member.isdir() or member.name == "bin/opam" else 0o644
    return member.replace(uid=0, gid=0, uname="", gname="", mtime=0, mode=mode, deep=False)


def docker(root: Path) -> None:
    """Pass only authenticated inputs to the image, independently of the host CPU."""
    binary = root / "docker-tools/opam"
    opam_client.install(binary, "x86_64")
    sources = root / "opam-repositories"
    for name in REPOSITORIES:
        opam_client.prepare_frozen_repository(sources, root / "downloads/opam-repositories", name)
    cache = root / "downloads/download-cache"
    packages = oracle_archives.prepare(cache, sources)
    hook = BUILD_HOOK if parallel_build() else ""
    with TemporaryDirectory(dir=root, prefix="docker-") as directory:
        archive = Path(directory) / "inputs.tar"
        with tarfile.open(archive, "w") as bundle:
            bundle.add(binary, arcname="bin/opam", filter=_docker_member)
            bundle.add(LOCK, arcname="certirocq.lock", filter=_docker_member)
            if hook:
                bundle.add(MAKEFILE, arcname=MAKEFILE.name, filter=_docker_member)
            for package in packages:
                bundle.add(package, arcname="download-cache/" + package.relative_to(cache).as_posix(),
                           filter=_docker_member)
            for name in REPOSITORIES:
                bundle.add(sources / name, arcname=f"repositories/{name}", filter=_docker_member)
        subprocess.run(("docker", "build", "--platform=linux/amd64", "--build-context",
                        f"oracle-inputs={directory}", "--build-arg",
                        f"INPUT_SHA256={receipts.digest(archive)}", "--build-arg",
                        f"ORACLE_HOOK={hook}", "--build-arg",
                        f"ORACLE_JOBS={env.worker_jobs(2048, label='oracle') if hook else ''}", "--build-arg",
                        f"OCAML_VERSION={gallina.ORACLE_OCAML_VERSION}", "--build-arg",
                        f"TOOLCHAIN_SWITCH={gallina.ORACLE_SWITCH}", "-t", "wasm-oracle",
                        "-f", str(TOOLS / "wasm-oracle/Dockerfile"), str(TOOLS)), check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="private native build directory")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--docker", action="store_true", help="build the amd64 image with the qualified lock")
    modes.add_argument("--candidate", action="store_true", help="build the isolated Q45 candidate")
    modes.add_argument("--replay-candidate", action="store_true", help="re-import and compare a candidate export")
    modes.add_argument("--projected-replay", action="store_true",
                       help="import a proposed candidate lock pending hosted comparison with the real build")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("FAIL run the oracle bootstrap in the Linux guest", file=sys.stderr)
        return 1
    try:
        root = guest.prepare_root(args.root)
        if diagnostics := os.environ.get("ORACLE_OPAM_JSON", ""):
            # Keep per-package durations local to the bootstrap subprocess.
            os.environ["OPAMJSON"] = diagnostics
        with env.hold_lock(root / "bootstrap", "oracle bootstrap"):
            if args.docker:
                docker(root)
            elif args.replay_candidate:
                export = replay_input(root)
                native(guest.prepare_root(root / "replay"), True, export)
            elif args.projected_replay:
                projected_replay(root)
            else:
                native(root, args.candidate)
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f"FAIL oracle bootstrap: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
