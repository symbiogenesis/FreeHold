# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the CertiRocq installation, replay and Docker input selection."""

import os
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import IO
from unittest.mock import patch

from ci import bootstrap_oracle as oracle
from tests.harness import Case, ensure
from vos import gallina, opam_client, receipts

_METADATA = 'opam-version: "2.0"\n'


def _refuse(check: Callable[[], object], message: str) -> None:
    try:
        check()
    except ValueError as error:
        ensure(message in str(error), f"{message!r} missing from {error}")
        return
    raise AssertionError(f"missing refusal for {message}")


def _candidate() -> str:
    packages = [f"ocaml-base-compiler.{gallina.ORACLE_REFRESH_OCAML}",
                f"rocq-core.{gallina.ORACLE_ROCQ_VERSION}", f"ocamlfind.{oracle.env.OCAMLFIND_VERSION}",
                f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}", *gallina.ORACLE_REFRESH_PACKAGES]
    return ("installed: [\n" + "".join(f'  "{entry}"\n' for entry in packages)
            + ']\npackage "rocq-certirocq" {\n'
            + f'version: "{gallina.CERTIROCQ_VERSION}"\n{_METADATA}}}\n')


def _boundaries() -> None:
    switch, steps = oracle.recipe(False)
    ensure(switch == gallina.ORACLE_SWITCH and str(oracle.LOCK) in steps[1]
           and "--no-action" in steps[-1], "production must import the qualified export")
    _refuse(lambda: oracle.recipe(False, Path("candidate")), "cannot replace")
    export = _candidate()
    oracle.check_export(export, _METADATA, True)
    _refuse(lambda: oracle.check_export(export, _METADATA, False), "qualified snapshot")
    _refuse(lambda: oracle.check_export(export, _METADATA + "build: []", True), "installed CertiRocq")
    _refuse(lambda: oracle.check_export(export.replace(gallina.ORACLE_REFRESH_PACKAGES[0], "other.1"),
                                       _METADATA, True), "missing oracle candidate")


def _install(path: Path, machine: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(machine.encode())


def _private_replay() -> None:
    switch, _ = oracle.recipe(True)
    payload = _candidate()

    def export(argv: tuple[str, ...], log: IO[str], *, declining: bool) -> None:
        ensure(declining and argv[:5] == ("opam", "switch", "export", "--full", "--freeze"),
               f"candidate needs a full frozen export: {argv}")
        target = Path(argv[-1])
        target.write_bytes(payload.encode())
        opam = Path(os.environ["OPAMROOT"])
        metadata = opam / switch / ".opam-switch/packages" / f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}"
        metadata.mkdir(parents=True)
        (metadata / "opam").write_bytes(_METADATA.encode())

    def initialize(opam: Path, log: IO[str], sources: Path, names: tuple[str, ...]
                   ) -> tuple[str, list[dict[str, str]]]:
        ensure(names == opam_client.ROCQ_REPOSITORIES and opam == Path(os.environ["OPAMROOT"]),
               "the candidate must use its own verified root")
        return "created", opam_client.frozen_manifest(sources, names)

    with (tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, {}),
          patch.dict(opam_client.OPAM_HASHES, {}, clear=True),
          patch.object(oracle.env, "worker_jobs", return_value=1),
          patch.object(opam_client, "install", side_effect=_install),
          patch.object(oracle.guest, "initialize_repositories", side_effect=initialize),
          patch.object(oracle.guest, "install_switch") as install,
          patch.object(oracle.guest, "run", side_effect=export)):
        root = Path(scratch)
        oracle.native(root, True)
        _refuse(lambda: oracle.replay_input(root), "differs from its build receipt")
        opam_client.OPAM_HASHES["fixture"] = ("fixture", receipts.digest(root / "bin/opam"))
        source = oracle.replay_input(root)
        ensure(install.call_args.args[0] == gallina.oracle_candidate_build(gallina.ORACLE_REFRESH_OCAML),
               "the isolated build follows the Q45 candidate recipe")
        replay = root / "replay"
        replay.mkdir()
        oracle.native(replay, True, source)
        steps = install.call_args.args[0]
        ensure(str(source) in steps[1] and "--no-action" in steps[-1],
               "replay imports the actual export and restores only the compiler invariant")
        _refuse(lambda: oracle.native(replay, True, source), "independent empty")
        altered = root / "altered"
        altered.mkdir()
        payload += "\n"
        _refuse(lambda: oracle.native(altered, True, source), "re-export differs")
        ensure(not (altered / f"{switch}.sh").exists(), "a failed replay published activation")
        source.write_bytes(payload.encode())
        _refuse(lambda: oracle.replay_input(root), "differs from its build receipt")


def _docker_transfer() -> None:
    def prepare(sources: Path, downloads: Path, name: str) -> None:
        (sources / name).mkdir(parents=True)
        (sources / name / "repo").write_bytes(name.encode())

    def build(argv: tuple[str, ...], *, check: bool) -> None:
        context = argv[argv.index("--build-context") + 1].removeprefix("oracle-inputs=")
        archive = Path(context) / "inputs.tar"
        ensure(check and "--platform=linux/amd64" in argv
               and f"INPUT_SHA256={receipts.digest(archive)}" in argv, "unbound image inputs")
        with tarfile.open(archive) as bundle:
            actual = {}
            for member in bundle:
                if member.isfile() and (stream := bundle.extractfile(member)) is not None:
                    ensure(member.mtime == 0 and member.uid == 0 and member.gid == 0,
                           "Docker transport depends on local file timestamps or ownership")
                    with stream:
                        actual[member.name] = stream.read()
        ensure(actual == {"bin/opam": b"x86_64", "certirocq.lock": oracle.LOCK.read_bytes(),
                          **{f"repositories/{name}/repo": name.encode() for name in oracle.REPOSITORIES}},
               "Docker inputs differ from the reviewed client, snapshot and repositories")

    with (tempfile.TemporaryDirectory() as scratch,
          patch.object(opam_client, "install", side_effect=_install),
          patch.object(opam_client, "prepare_frozen_repository", side_effect=prepare),
          patch.object(oracle.subprocess, "run", side_effect=build) as docker):
        oracle.docker(Path(scratch))
        docker.assert_called_once()


def cases() -> list[Case]:
    return [Case("qualified lock and candidate provenance stay separate", _boundaries),
            Case("candidate clean import compares full exports", _private_replay),
            Case("Docker receives the authenticated amd64 bundle", _docker_transfer)]
