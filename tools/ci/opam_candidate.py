#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage the reviewed Q45 trial and verify cold Guest CI installations."""

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from vos.atomic import atomic_path  # noqa: E402
from vos.jsonutil import unique_object  # noqa: E402
from vos.pyversion import require_supported  # noqa: E402

CANDIDATES = Path("docs/implementation/evidence/opam-20261224")
PIN = Path("tools/vos/proofenv.py")
LOCKS = {"rocq": "proof-gate.lock", "sail": "sail.lock"}
TRIAL_SHA256 = {
    "proof-gate.lock": "e6046458df970a467ae9a5167d69ab67c15938b8e83da339d51fa36782f50318",
    "sail.lock": "8a0868db08830124ed9c693d03499ddf257ac4021f1891530f9c82b71f4d264d",
}
VERSION = "9.3.1"
# The [release regressions](../../docs/implementation/evidence/opam-20261224/rocq-regressions.md)
# use the same source archive opam downloaded to build the prover.
RELEASE_SHA256 = "2faee603cb93d283558ece301961d06ded0cb60cdb27d312b18e03d7002f53c3"
BUGS = (15842, 22287, 22386, 22387, 22389, 22424, 22510, 22555, 22645)
EXPECTED_AXIOMS = {15842: ["bug_15842.DONTFAIL.id"], 22510: ["bug_22510.prop_ext"]}


def trial_exports(root: Path, *, candidate: bool = True) -> dict[str, bytes]:
    """Bind the two reviewed exports and require the same base for replay consumers."""
    from ci import sail_support_route as support
    from vos import compiler_component, receipts

    owner = CANDIDATES if candidate else Path("tools/opam")
    exports = {name: (root / owner / name).read_bytes() for name in LOCKS.values()}
    if {name: receipts.digest_bytes(data) for name, data in exports.items()} != TRIAL_SHA256:
        raise ValueError("opam exports differ from the reviewed locks")
    lock = support.CANDIDATE_LOCK
    if not candidate:
        lock = lock | {"path": "tools/opam/rocq.lock"}
    replay = support.asset(root, lock).read_text(encoding="utf-8")
    proof = compiler_component.installed(exports[LOCKS["rocq"]].decode())
    if set(compiler_component.installed(replay)) != {*proof, "rocq-stdpp.1.13.0"}:
        raise ValueError("the replay base differs from the proof switch plus stdpp")
    return exports


def replacements(root: Path) -> dict[Path, bytes]:
    """Review exactly the snapshots and expected prover the runner would use."""
    source = (root / PIN).read_bytes()
    exports = trial_exports(root)
    reviewed = f'\nROCQ_VERSION = "{VERSION}"\n'.encode()
    if source.count(reviewed) == 1:
        # A replay after adoption must never repair a partially promoted checkout.
        trial_exports(root, candidate=False)
        return {}
    old = b'\nROCQ_VERSION = "9.3.0"\n'
    if source.count(old) != 1:
        raise ValueError("the production Rocq pin has moved, review the trial")
    changes = {root / PIN: source.replace(old, reviewed)}
    for name, candidate in exports.items():
        destination = root / "tools/opam" / name
        if not candidate or candidate == destination.read_bytes():
            raise ValueError(f"{name} needs a distinct candidate export")
        changes[destination] = candidate
    return changes


def stage(root: Path) -> None:
    """Change only the two snapshots and the expected prover in the runner copy."""
    for path, data in replacements(root).items():
        with atomic_path(path) as pending:
            pending.write_bytes(data)


def release_sources(opam: Path, work: Path) -> None:
    """Stage only the selected upstream assertions in a fresh native directory."""
    from vos import receipts

    archive = opam / "download-cache/sha256" / RELEASE_SHA256[:2] / RELEASE_SHA256
    data = archive.read_bytes()
    if receipts.digest_bytes(data) != RELEASE_SHA256:
        raise ValueError("the cached Rocq release differs from the reviewed archive")
    work.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source:
        for number in BUGS:
            name = f"bug_{number}.v"
            member = source.getmember(f"rocq-{VERSION}/test-suite/bugs/{name}")
            if not member.isfile() or (stream := source.extractfile(member)) is None:
                raise ValueError(f"expected a regular release fixture for {name}")
            with stream:
                (work / name).write_bytes(stream.read())


def regressions(root: Path, guest: Path, opam: Path, switch: str) -> None:
    """Replay the compiler assertions and both checker modes on the verified proof switch."""
    from vos import proofaudit, receipts

    work = guest / "build/rocq-regressions"
    logs = guest / "logs/rocq-regressions"
    logs.mkdir(parents=True)
    release_sources(opam, work)
    tools = opam / switch / "bin"
    compiler, checker = tools / "rocq", tools / "rocqchk"
    environment = dict(os.environ, OPAMROOT=str(opam),
                       PATH=os.pathsep.join((str(guest / "bin"), os.environ["PATH"])))

    def run(label: str, *args: str | Path) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(args, cwd=work, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=300, check=False)
        receipts.write(logs / f"{label}.json", {
            "argv": list(map(str, args)), "exit_code": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr})
        result.check_returncode()
        return result

    if (run("compiler", compiler, "--version").stdout.splitlines()[:1]
            != [f"The Rocq Prover, version {VERSION}"]
            or run("checker", checker, "--version").stdout.strip()
            != f"The Rocq Proof Checker, version {VERSION}"):
        raise ValueError(f"Q45 requires the Rocq {VERSION} compiler and checker")
    for number in BUGS:
        module = f"bug_{number}"
        flags = ("-native-compiler", "no") if number == 22645 else ()
        run(f"{module}-compile", compiler, "c", "-q", *flags, f"{module}.v")
        for mode, options in (("norec", ("-norec",)), ("recursive", ())):
            result = run(f"{module}-{mode}", checker, "-silent", "-o", *options, module)
            if result.stdout or proofaudit.kernel_context(result.stderr) != EXPECTED_AXIOMS.get(number, []):
                raise ValueError(f"unexpected {mode} kernel context for {module}")
        print(f"ok {module} compiler, nonrecursive and recursive checks")
    resolver = root / "tools/checker-reproductions/resolver-roots/run.sh"
    run("resolver", "bash", resolver, switch, work / "resolver")
    receipts.write(logs / "result.json", {
        "version": VERSION, "release_sha256": RELEASE_SHA256, "switch": switch,
        "lock_sha256": receipts.digest(guest / "logs" / LOCKS["rocq"]),
        "tools": receipts.file_digests(tools, ("rocq", "rocqchk")),
        "fixtures": receipts.file_digests(work, (f"bug_{n}.v" for n in BUGS)),
        "resolver": (work / "resolver/tools.txt").read_text(encoding="utf-8")})


def verify(root: Path, guest: Path, selected: list[str]) -> None:
    """Require the bootstrap and a fresh export to agree with each requested snapshot."""
    from ci.bootstrap_guest import OPAM_ROOTS
    from vos import env, receipts

    logs = guest / "logs"
    record = json.loads((logs / "bootstrap.json").read_bytes(), object_pairs_hook=unique_object)
    if (record["rocq"] != VERSION
            or record["exit_code"] != 0 or record["toolchains"] != selected
            or record["source_revision"] != os.environ["GUEST_REVISION"]):
        raise ValueError("cold bootstrap differs from the requested prover, tools or revision")
    snapshots = {}
    candidate = os.environ["GUEST_OPAM_CANDIDATE"] == "true"
    exports = trial_exports(root, candidate=candidate)
    for name, switch in (("rocq", env.ROCQ_SWITCH), ("sail", env.SAIL_SWITCH)):
        if name not in selected:
            continue
        filename = LOCKS[name]
        expected = exports[filename]
        output = logs / filename
        # Import into an empty switch leaves its compiler invariant empty. Restore
        # that metadata without allowing a second solver run to change any package.
        switch_args = [f"--root={guest / OPAM_ROOTS[name]}", f"--switch={switch}"]
        subprocess.run([guest / "bin/opam", "switch", "set-invariant", *switch_args,
                        "--no-action", f"ocaml-base-compiler.{env.OCAML_VERSION}", "-y"],
                       check=True, timeout=120, stdin=subprocess.DEVNULL)
        exported = subprocess.check_output(
            [guest / "bin/opam", "switch", "export", *switch_args, "-"],
            timeout=120, stdin=subprocess.DEVNULL)
        with atomic_path(output) as pending:
            pending.write_bytes(exported)
        if exported != expected or (root / "tools/opam" / filename).read_bytes() != expected:
            raise ValueError(f"imported {switch} differs from {filename}")
        snapshots[name] = receipts.digest(output)
    if not snapshots or snapshots != record["snapshots"]:
        raise ValueError("bootstrap did not consume the reviewed exports")
    if candidate:
        diff = subprocess.check_output(["git", "diff", "HEAD", "--", PIN, "tools/opam"], cwd=root)
        with atomic_path(logs / "opam-candidate.patch") as pending:
            pending.write_bytes(diff)
    if selected == ["rocq"]:
        regressions(root, guest, guest / OPAM_ROOTS["rocq"], env.ROCQ_SWITCH)


def main() -> None:
    require_supported(ROOT)
    trial = os.environ.get("GUEST_OPAM_CANDIDATE")
    event = os.environ.get("GITHUB_EVENT_NAME")
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GUEST_COLD") != "true"
            or trial not in {"true", "false"}
            or not (event == "workflow_dispatch" or (event == "schedule" and trial == "false"))
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or Path(os.environ["GITHUB_WORKSPACE"]).resolve() != ROOT):
        raise SystemExit("opam verification requires a cold Guest CI checkout on main")
    match sys.argv[1:]:
        case ["stage"] if trial == "true":
            # Never cache the production version while preparing a same-size
            # source replacement for the next interpreter on this runner.
            sys.dont_write_bytecode = True
            subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", PIN, "tools/opam", CANDIDATES],
                           cwd=ROOT, check=True)
            stage(ROOT)
        case ["verify", *options]:
            from ci.bootstrap_guest import TOOLCHAINS, selection

            parser = argparse.ArgumentParser(suggest_on_error=True)
            parser.add_argument("--toolchain", action="append", required=True, choices=TOOLCHAINS)
            verify(ROOT, Path.home() / "freehold-guest", list(selection(parser.parse_args(options).toolchain)))
        case _:
            raise SystemExit("expected stage or verify")


if __name__ == "__main__":
    main()
