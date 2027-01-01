# SPDX-License-Identifier: Apache-2.0
"""The instrument route's provisioning: its prerequisites, the side's declarations, the
recipe each build runs, the closure it records and the refusals before any build."""

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ci import bootstrap_guest
from ci import bootstrap_instrument as bootstrap
from ci import instrument_route as route
from tests.harness import Case, ensure
from tests.test_opam_client import opam_root
from vos import opam_client

# A side's INSTALL switch, named apart from its RECIPE switch so that the switch each
# build chooses shows.
_SWITCH = "verifiedos-quickchick-base-ocaml-5.4.1"
_INSTALL = [["opam", "switch", "create", _SWITCH,
             "--repos=rocq-released,default", "--empty", "--no-switch", "-y"],
            ["opam", "switch", "import", "/side/tools/opam/quickchick.lock",
             f"--switch={_SWITCH}", "-y"]]
_RECIPE = [["opam", "switch", "create", "verifiedos-quickchick-9.3.0-ocaml-5.4.1",
            "--repos=rocq-released,default", "--no-switch", "-y"],
           ["opam", "pin", "add", "--switch=verifiedos-quickchick-9.3.0-ocaml-5.4.1",
            "coq-quickchick.dev", "git+https://github.com/QuickChick/QuickChick.git#3d4d"],
           ["opam", "install", "--switch=verifiedos-quickchick-9.3.0-ocaml-5.4.1", "-y",
            "coq-quickchick.dev"]]


def _decl(**changes: object) -> dict[str, object]:
    found: dict[str, object] = {
        "install": _INSTALL, "recipe": _RECIPE,
        "switch": _SWITCH,
        "recipe_switch": "verifiedos-quickchick-9.3.0-ocaml-5.4.1",
        "subject": "proofs/CyclicExecutive.v"}
    found.update(changes)
    return found


def _prerequisites() -> None:
    expected = [name for name in bootstrap_guest.packages(("rocq",)) if name != "time"]
    ensure(list(bootstrap.PACKAGES) == expected, "the instrument needs only the native switch packages")
    installed = "".join(f"{name}\tinstall ok installed\n" for name in expected)
    for output in (installed, installed + "m4\tinstall ok installed\n"):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=output)) as query:
            try:
                record = bootstrap.system_packages(False)
            except ValueError as error:
                ensure(output != installed and "m4" in str(error), str(error))
            else:
                ensure(output == installed and record == {"required": expected, "missing": [], "installed": []},
                       "only an unambiguous installation may publish the instrument prerequisite receipt")
            ensure(query.call_count == 1 and query.call_args.kwargs["stdin"] == subprocess.DEVNULL,
                   "the instrument must query packages once without reading stdin")


def _builds_choose_their_recipe() -> None:
    name, steps, switch, flag = bootstrap.plan_build(_decl(), "install", None)
    ensure(name == "INSTALL" and steps == _INSTALL and flag == ""
           and switch == _SWITCH,
           "an install build runs INSTALL into QUICKCHICK_SWITCH, checked without a flag")
    name, steps, switch, flag = bootstrap.plan_build(_decl(), "recipe", None)
    ensure(name == "RECIPE" and steps == _RECIPE and flag == "--recipe"
           and switch == "verifiedos-quickchick-9.3.0-ocaml-5.4.1",
           "a recipe build runs RECIPE into QUICKCHICK_RECIPE_SWITCH, checked with --recipe")
    export = Path("build") / "export" / "quickchick.lock"
    name, steps, switch, flag = bootstrap.plan_build(_decl(), "recipe", export)
    ensure(steps == [["opam", "switch", "create", switch, "--repos=rocq-released,default",
                      "--empty", "--no-switch", "-y"],
                     ["opam", "switch", "import", str(export), f"--switch={switch}", "-y"]]
           and flag == "--recipe" and switch == "verifiedos-quickchick-9.3.0-ocaml-5.4.1",
           f"an import fills the build recipe's switch by create-and-import: {steps!r}")


def _builds_refuse_what_they_cannot_run() -> None:
    cases: list[tuple[dict[str, object], str, str]] = [
        (_decl(recipe=None), "recipe", "declares no `quickchick.RECIPE`"),
        (_decl(install=[]), "install", "declares no `quickchick.INSTALL`"),
        (_decl(install=[["sh", "-c", "true"], *_INSTALL]), "install", "not an opam command"),
        (_decl(install=[*_INSTALL, _INSTALL[0]]), "install", "creates 2 switches"),
        (_decl(install=_INSTALL[1:]), "install", "creates 0 switches"),
        (_decl(switch="another"), "install", "not the declared 'another'"),
        (_decl(recipe_switch=None), "recipe", "not the declared None"),
        (_decl(), "certirocq", "no build"),
    ]
    for decl, build, fragment in cases:
        try:
            bootstrap.plan_build(decl, build, None)
        except ValueError as error:
            ensure(fragment in str(error), f"{fragment!r} in {error}")
            continue
        raise AssertionError(f"a recipe the route cannot run must be refused ({fragment!r})")


def _release_import_restores_the_compiler() -> None:
    export = Path("build") / "export" / "quickchick.lock"
    compiler = "ocaml-base-compiler.5.4.1"
    steps = [[*_RECIPE[0], f"--packages={compiler}"]]
    release = _decl(recipe=steps, recipe_version="2.2.1")
    _, imported, switch, _ = bootstrap.plan_build(release, "recipe", export)
    ensure(len(imported) == 3 and imported[1][2] == "import" and imported[-1] == [
        "opam", "switch", "set-invariant", f"--switch={switch}", "--no-action", compiler, "-y"],
        f"restore only the release compiler metadata after import: {imported}")
    ensure(bootstrap.plan_build(release, "recipe", None)[1] == steps
           and len(bootstrap.plan_build(release, "install", export)[1]) == 2,
           "the fresh recipe and qualified import keep their own commands")
    invariant = ["opam", "switch", "set-invariant", f"--switch={_SWITCH}",
                 "--no-action", compiler, "-y"]
    _, imported, _, flag = bootstrap.plan_build(
        _decl(install=[*_INSTALL, invariant]), "install", export)
    ensure(imported[1][3] == str(export) and imported[2:] == [invariant] and flag == "",
           "the qualified import restores the same invariant on independent re-export")
    for bad_steps in ([invariant, invariant], [invariant[:-1]], [[*invariant[:5], "ocaml", "-y"]]):
        try:
            bootstrap.plan_build(_decl(install=[*_INSTALL, *bad_steps]), "install", export)
        except ValueError as error:
            ensure("one exact OCaml compiler" in str(error), str(error))
            continue
        raise AssertionError(f"ambiguous or malformed invariant accepted: {bad_steps}")
    for flags in ([], ["--packages=ocaml"], [f"--packages={compiler}"] * 2):
        bad = _decl(recipe=[[*_RECIPE[0], *flags]], recipe_version="2.2.1")
        try:
            bootstrap.plan_build(bad, "recipe", export)
        except ValueError as error:
            ensure("one exact OCaml compiler" in str(error), str(error))
            continue
        raise AssertionError(f"ambiguous or missing compiler accepted: {flags}")


def _declarations_are_the_sides() -> None:
    files = {
        "tools/vos/__init__.py": "",
        "tools/vos/cli/__init__.py": "",
        "tools/vos/gallina.py": 'QUICKCHICK_SWITCH = "qc-base"\n'
                                'QUICKCHICK_RECIPE_SWITCH = "qc-9.3.0"\n',
        "tools/vos/cli/quickchick.py": (
            "from vos import gallina\n"
            'INSTALL = (("opam", "switch", "create", gallina.QUICKCHICK_SWITCH),)\n'),
        "tools/vos/cli/seed.py": 'COQ_SUBJECT = "proofs/CyclicExecutive.v"\n',
    }
    with tempfile.TemporaryDirectory() as scratch:
        side = Path(scratch)
        for rel, text in files.items():
            (side / rel).parent.mkdir(parents=True, exist_ok=True)
            (side / rel).write_text(text, encoding="utf-8")
        found = bootstrap.declarations(side)
        ensure(found == {"install": [["opam", "switch", "create", "qc-base"]], "recipe": None,
                         "switch": "qc-base", "recipe_switch": "qc-9.3.0",
                         "subject": "proofs/CyclicExecutive.v", "recipe_version": None},
               f"the side's own declarations are read, RECIPE absent as null: {found!r}")
        (side / "tools/vos/cli/quickchick.py").write_text("raise SystemExit(3)\n",
                                                          encoding="utf-8")
        try:
            bootstrap.declarations(side)
        except ValueError as error:
            ensure("did not load" in str(error), str(error))
        else:
            raise AssertionError("a side whose declarations do not load is refused")


def _closure_and_reexport() -> None:
    text = ("coq-quickchick  dev  git+https://github.com/QuickChick/QuickChick.git#3d4d6c0e9f\n"
            "ocaml  5.4.1  --\n\nrocq-core 9.3.0\n")
    found = bootstrap.parse_closure(text)
    ensure(found == [{"name": "coq-quickchick", "version": "dev",
                      "pin": "git+https://github.com/QuickChick/QuickChick.git#3d4d6c0e9f"},
                     {"name": "ocaml", "version": "5.4.1", "pin": ""},
                     {"name": "rocq-core", "version": "9.3.0", "pin": ""}],
           f"each installed package with its pin: {found!r}")
    pins = route.pins_of(route.closure_of({"closure": found}) or [])
    ensure(pins == {"coq-quickchick": ("git+https://github.com/QuickChick/QuickChick.git",
                                       "3d4d6c0e9f")},
           f"a pin's URL and commit are read from the closure: {pins!r}")
    for bad in ("", "ocaml\n"):
        try:
            bootstrap.parse_closure(bad)
        except ValueError:
            continue
        raise AssertionError(f"an empty or versionless closure is refused: {bad!r}")
    same = bootstrap.reexport_observation(b"a\n", b"a\n")
    moved = bootstrap.reexport_observation(b"a\nb\n", b"a\nc\n")
    ensure(same["identical"] is True and same["sha256"] == hashlib.sha256(b"a\n").hexdigest()
           and moved["identical"] is False and "+c" in route.as_list(moved["difference"]),
           f"the re-export's byte difference is recorded: {moved!r}")


def _refusals_before_any_build() -> None:
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        export = root / "quickchick.lock"
        export.write_text("opam-version: \"2.0\"\n", encoding="utf-8")
        digest = hashlib.sha256(export.read_bytes()).hexdigest()
        args = argparse.Namespace(root=root, side=root, build="install", import_export=export,
                                  expect_sha256="0" * 64, install_system=False,
                                  github_env=None, github_path=None)
        with patch.object(sys, "platform", "linux"), \
                patch("platform.machine", return_value="x86_64"), \
                patch.object(bootstrap, "side_revision", return_value="a" * 40):
            for expected, fragment in (("0" * 64, "not the build job's recorded"),
                                       ("", "not the build job's recorded")):
                args.expect_sha256 = expected
                try:
                    bootstrap.provision(args, runner=lambda argv, environment: 0)
                except ValueError as error:
                    ensure(fragment in str(error) and digest in str(error), str(error))
                    continue
                raise AssertionError("an export at another SHA-256 must be refused")
            receipt = route.load_receipt(root)
            ensure(receipt.get("source_revision") == "a" * 40,
                   f"a provisioning refused early still records its tested revision: "
                   f"{receipt!r}")
            (root / "opam").mkdir()
            try:
                bootstrap.provision(args, runner=lambda argv, environment: 0)
            except ValueError as error:
                ensure("fresh root" in str(error), str(error))
            else:
                raise AssertionError("a root that already stands must be refused")
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        ensure(bootstrap.held_subject(root, _decl()) == "proofs/CyclicExecutive.v",
               "a receipt naming no subject takes the side's")
        route.update_inputs(root, subject="proofs/CyclicExecutive.v")
        ensure(bootstrap.held_subject(root, _decl()) == "proofs/CyclicExecutive.v",
               "a side naming the plan's subject holds")
        try:
            bootstrap.held_subject(root, _decl(subject="proofs/Other.v"))
        except ValueError as error:
            ensure("the plan 'proofs/CyclicExecutive.v'" in str(error), str(error))
        else:
            raise AssertionError("a side whose subject is not the plan's is refused")
    with patch.object(bootstrap, "missing_packages", return_value=["bubblewrap"]):
        try:
            bootstrap.system_packages(False)
        except ValueError as error:
            ensure("bubblewrap" in str(error) and "--install-system" in str(error), str(error))
        else:
            raise AssertionError("a missing prerequisite is refused without --install-system")
    with patch.object(bootstrap, "missing_packages", return_value=[]):
        found = bootstrap.system_packages(False)
        ensure(found["missing"] == [] and found["installed"] == [],
               f"no prerequisite missing installs nothing: {found!r}")
    try:
        bootstrap.export_environment({"OPAMROOT": "a\nb"}, Path("bin"), None, None)
    except ValueError:
        pass
    else:
        raise AssertionError("an environment value with a line break is refused")


def _frozen_root(changed: bool) -> None:
    with tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, {}):
        root = Path(scratch)
        opam = root / "opam"
        names = opam_client.ROCQ_REPOSITORIES
        sources = root / "opam-repositories"
        configured = opam_client.frozen_urls(sources, names)
        commands = opam_client.create_route(configured)
        pins = opam_client.FROZEN_REPOSITORIES
        cache = opam / "repo/state-1.cache"
        launched: list[tuple[str, ...]] = []

        def run(argv: Sequence[str], environment: dict[str, str]) -> int:
            ensure(environment["OPAMROOT"] == str(opam), "wrong instrument root")
            launched.append(tuple(argv))
            if tuple(argv) == commands[-1]:
                opam_root(opam, "unpacked", {key: pins[key].revision for key in names}, configured)
                (opam / "config").write_text(
                    f'opam-root-version: "{opam_client.OPAM_ROOT_FORMAT}"\ninstalled-switches: ["{_SWITCH}"]\n',
                    encoding="utf-8")
                for key in names:
                    digest = opam_client.metadata_identity(opam / "repo" / key)
                    pins[key] = replace(pins[key], metadata_sha256=digest)
                cache.write_bytes(b"stale")
                if changed:
                    (opam / "repo/default/packages/p/p.1/opam").write_bytes(b"changed")
            if list(argv) == _INSTALL[0]:
                ensure(not cache.exists(), "stale solver state survived initialization")
                (opam / _SWITCH).mkdir()
            return 0

        args = argparse.Namespace(root=root, side=root, build="install", import_export=None,
                                  install_system=False, github_env=None, github_path=None)
        with (patch.object(sys, "platform", "linux"), patch("platform.machine", return_value="x86_64"),
              patch.dict(pins), patch.object(opam_client, "install"),
              patch.object(opam_client, "prepare_frozen_repository"),
              patch.object(opam_client, "prepare_compiler_install") as compiler,
              patch.object(opam_client, "prepare_menhir") as mirror,
              patch.object(bootstrap, "side_revision", return_value="a" * 40),
              patch.object(bootstrap, "declarations", return_value=_decl()),
              patch.object(bootstrap, "missing_packages", return_value=[]),
              patch.object(bootstrap, "_read", return_value=opam_client.OPAM_VERSION),
              patch.object(bootstrap, "closure", return_value=[])):
            try:
                bootstrap.provision(args, runner=run)
            except ValueError as error:
                mirror.assert_not_called()
                compiler.assert_not_called()
                ensure(changed and "metadata disagrees" in str(error) and launched == list(commands),
                       f"metadata drift must stop before switch creation: {launched}, {error}")
                return
            mirror.assert_called_once_with(opam / "download-cache", opam / "repo")
            compiler.assert_called_once_with(opam)
            ensure(not changed and launched == [*commands, *map(tuple, _INSTALL)],
                   f"expected the frozen route before switch creation, got {launched}")
            expected = [{"name": key, "url": url, "stamp": pins[key].revision,
                         "metadata_sha256": pins[key].metadata_sha256,
                         "archive_sha256": pins[key].archive_sha256} for key, url in configured]
            ensure(route.load_receipt(root)["opam_repositories"] == expected,
                   "the receipt did not bind the reviewed metadata")


def cases() -> list[Case]:
    return [Case("prerequisites", _prerequisites),
            Case("instrument uses verified private metadata", lambda: _frozen_root(False)),
            Case("changed metadata stops the instrument", lambda: _frozen_root(True)),
            Case("builds-choose-their-recipe", _builds_choose_their_recipe),
            Case("release-import-restores-the-compiler", _release_import_restores_the_compiler),
            Case("builds-refuse-what-they-cannot-run", _builds_refuse_what_they_cannot_run),
            Case("declarations-are-the-sides", _declarations_are_the_sides),
            Case("closure-and-reexport", _closure_and_reexport),
            Case("refusals-before-any-build", _refusals_before_any_build)]
