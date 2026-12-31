# SPDX-License-Identifier: Apache-2.0
"""M7.1 boot harness: inspect the roster, compose a recipe image, and boot it on the emulator.

    python tools/run.py boot roster [--roster PATH]          the roster and what blocks it
    python tools/run.py boot compose RECIPE [--out DIR]      the image and its boot record
    python tools/run.py boot run RECIPE [--out DIR]          boot a composed image, digest it

Implements [boot-roster.md](../../../docs/implementation/contracts/boot-roster.md).
Exit codes: 0 when all contract checks pass, 1 on a contract refusal, and 2 on an
unreadable input, missing record, or unavailable simulator.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import cast

from vos import boot, copy_replay, corpus, env, fixed_boot, fixed_boot_fixture, package_artifacts
from vos import image as elf_format

SCOPE = ("boot harness evidence at the composed boundary; M7.1 acceptance stays open "
         "while any listed join is open")


def _output_directory(name: str, requested_path: str | None) -> Path:
    if bool(requested_path):
        return Path(requested_path)
    # The guest's outputs are the lane's; a host composition is derived output under the
    # ignored build tree, on freeze-emit's precedent.
    if sys.platform == "win32":
        return corpus.find_root() / "build" / "boot" / name
    return env.load(toolchain=False).lane_root / "boot" / name


def cmd_roster(args: argparse.Namespace) -> int:
    root = corpus.find_root()
    try:
        roster = boot.load_roster(root, args.roster)
    except boot.RecipeError as exc:
        print(f"FAIL boot roster: {exc}")
        return 2
    width = max(len(m.id) for m in roster.members)
    for m in roster.members:
        rank = "n/a" if m.rank is None else str(m.rank)
        print(f"  {m.id:<{width}}  {m.kind:<7} rank {rank:<3} {m.status:<14} owner {m.owner}")
    blocking = roster.blocking()
    counts = {s: sum(1 for m in roster.members if m.status == s) for s in boot.STATUSES}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    print(f"{'ok' if not blocking else 'OPEN'} boot roster: {len(roster.members)} member(s) in "
          f"{roster.source}: {summary}")
    if blocking:
        print(f"  acceptance is blocked until {len(blocking)} member(s) have an executable "
              f"product: {', '.join(m.id for m in blocking)}")
    # Reading the roster succeeds whatever it says; a blocked roster is the state of the
    # work and not a malformed input, so the verdict line carries it and the code does not.
    return 0


def cmd_compose(args: argparse.Namespace) -> int:
    root = corpus.find_root()
    try:
        recipe = boot.load_recipe(root, args.recipe)
        out = _output_directory(recipe.name, args.out)
        record = boot.compose(root, recipe, out)
    except (boot.RecipeError, OSError) as exc:
        print(f"FAIL boot compose: {exc}")
        return 2
    except boot.RefusalError as exc:
        print(f"FAIL boot compose: {exc}")
        return 1
    picture = cast("dict[str, object]", record["image"])
    print(f"ok boot compose: {recipe.name}, {len(recipe.members)} member(s), image "
          f"{picture['sha256']} ({picture['bytes']} bytes), composition "
          f"{record['composition_sha256']}")
    print(f"  wrote {out / 'record.json'}")
    for join in cast("list[str]", record["open"]):
        print(f"  open: {join}")
    return 0


def _simulator(args: argparse.Namespace) -> Path | None:
    if args.simulator:
        return Path(args.simulator)
    if sys.platform == "win32":
        return None
    return env.load(toolchain=False).simulator


def cmd_run(args: argparse.Namespace) -> int:
    root = corpus.find_root()
    try:
        recipe_snapshot = (root / args.recipe).read_bytes()
        recipe = boot.parse_recipe(recipe_snapshot, args.recipe)
        out = _output_directory(recipe.name, args.out)
        record, record_snapshot = boot.read_record(out)
        composed = cast("dict[str, str]", record["recipe"])["path"]
        if composed != recipe.path:
            print(f"FAIL boot run: {out / 'record.json'} was composed from {composed}, "
                  f"not {recipe.path}")
            return 1
        findings = boot.stale(root, record, out)
    except (boot.RecipeError, OSError) as exc:
        print(f"FAIL boot run: {exc}")
        return 2
    if findings:
        for finding in findings:
            print(f"FAIL boot run: {finding}")
        print("  compose the recipe again after reviewing what changed")
        return 1

    simulator = _simulator(args)
    if simulator is None or not simulator.is_file():
        where = "on this lane" if simulator is None else f"at {simulator}"
        print(f"FAIL boot run: no golden emulator {where}; run it in the guest after "
              f"`python tools/run.py model build`, or pass --simulator PATH")
        return 2
    try:
        return _boot(args, root, recipe, record, out, simulator,
                     recipe_snapshot=recipe_snapshot, record_snapshot=record_snapshot)
    except boot.RefusalError as exc:
        print(f"FAIL boot run: {exc}")
        return 1
    except (boot.RecipeError, OSError) as exc:
        print(f"FAIL boot run: {exc}")
        return 2


def cmd_prepare_fixed_fixture(args: argparse.Namespace) -> int:
    try:
        result = fixed_boot_fixture.prepare(corpus.find_root(), args.out)
    except OSError as error:
        print(f"FAIL boot prepare-fixed-fixture: {error}")
        return 2
    except package_artifacts.PackageError as error:
        print(f"FAIL boot prepare-fixed-fixture: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_replay_copy(args: argparse.Namespace) -> int:
    try:
        lane = env.load().lane_root
        result = copy_replay.run(corpus.find_root(), lane, args.build, args.out, compiler=args.switcher_ccomp)
    except OSError as error:
        print(f"FAIL boot replay-copy: {error}")
        return 2
    except ValueError as error:
        print(f"FAIL boot replay-copy: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_probe_storage(args: argparse.Namespace) -> int:
    from vos import dialect, storage_integrity_target, storage_resident_controls

    try:
        root, lane = corpus.find_root(), env.load().lane_root
        if args.command == "probe-integrity":
            result = storage_integrity_target.run(root, lane, args.build, args.ccomp, args.out, args.build_source)
        else:
            result = storage_resident_controls.paired(root, lane, args.build, args.ccomp, args.out,
                                                       args.build_source, reclaim=args.reclaim,
                                                       authenticated=args.authenticated,
                                                       recovery=args.checkpoint_recovery)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot {args.command}: {error}")
        return 2
    except (RuntimeError, ValueError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot {args.command}: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_probe_roster(args: argparse.Namespace) -> int:
    from vos import dialect, roster_target

    try:
        result = roster_target.run(corpus.find_root(), env.load().lane_root, args.build, args.ccomp,
                                   args.out, build_source=args.build_source, openssl_root=args.openssl_root)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot probe-roster: {error}")
        return 2
    except (RuntimeError, ValueError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot probe-roster: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_verify_roster(args: argparse.Namespace) -> int:
    from vos import dialect, roster_signature

    try:
        result = roster_signature.run(corpus.find_root(), env.load().lane_root, args.build, args.build_source,
                                      args.capture, args.report_sha256, args.out)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot verify-roster: {error}")
        return 2
    except (RuntimeError, ValueError, KeyError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot verify-roster: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_replay_roster_grants(args: argparse.Namespace) -> int:
    from vos import dialect, roster_grants, roster_permissions

    probe = args.command == "probe-supervisor-grants"
    try:
        root, lane = corpus.find_root(), env.load().lane_root
        if probe:
            record = roster_permissions.run(root, lane, args.build, args.build_source,
                                            authority_stops=args.authority_stops)
        else:
            record = roster_grants.run(root, lane, args.build, args.build_source,
                                       load_refusals=args.load_refusals, authority_stops=args.authority_stops)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot {args.command}: {error}")
        return 2
    except (RuntimeError, ValueError, KeyError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot {args.command}: {error}")
        return 1
    if not probe and not args.details:
        record.pop("observations")
    print(json.dumps(record, indent=2))
    return 0


def cmd_export_roster(args: argparse.Namespace) -> int:
    from vos import composer, dialect, roster_rebuild

    command = args.command
    export = roster_rebuild.export_storage if command == "export-roster-storage" else roster_rebuild.export_copy
    try:
        root = corpus.find_root()
        record = export(root)
        if command == "export-roster-copy" and (args.certificate or args.check_certificate is not None):
            from vos import tal_copy_wire

            record = tal_copy_wire.replay(root, record, args.check_certificate)
        result = composer.canonical_bytes(record)
    except OSError as error:
        print(f"FAIL boot {command}: {error}")
        return 2
    except (RuntimeError, ValueError, KeyError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot {command}: {error}")
        return 1
    print(result.decode("utf-8"), end="")
    return 0


def cmd_rebuild_roster(args: argparse.Namespace) -> int:
    from vos import dialect, roster_rebuild

    try:
        result = roster_rebuild.run(corpus.find_root(), env.load().lane_root, args.ccomp,
                                    export_supervisor=args.export_supervisor, export_members=args.export_members,
                                    policy_refusals=args.policy_refusals, build_source=args.build_source)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot rebuild-roster: {error}")
        return 2
    except (RuntimeError, ValueError, KeyError, TypeError, dialect.AsmError) as error:
        print(f"FAIL boot rebuild-roster: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_measure_copy(args: argparse.Namespace) -> int:
    from vos import copy_measurement, dialect

    try:
        result = copy_measurement.run(corpus.find_root(), env.load().lane_root, args.build, args.ccomp, args.out)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL boot measure-copy: {error}")
        return 2
    except (ValueError, dialect.AsmError) as error:
        print(f"FAIL boot measure-copy: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_run_fixed(args: argparse.Namespace) -> int:
    root = corpus.find_root()
    try:
        recipe = fixed_boot.load_recipe(root, args.recipe)
        simulator = _simulator(args)
        if simulator is None or not simulator.is_file():
            print("FAIL boot run-fixed: no golden emulator; select this lane's emulator or --simulator PATH")
            return 2
        result = fixed_boot.run(root, recipe, _output_directory("fixed-package", args.out), simulator,
                                timeout=args.timeout, refresh=args.refresh, keep_trace=args.keep_trace)
    except (boot.RecipeError, OSError) as error:
        print(f"FAIL boot run-fixed: {error}")
        return 2
    except (boot.RefusalError, package_artifacts.PackageError) as error:
        print(f"FAIL boot run-fixed: {error}")
        return 1
    print(json.dumps(result, indent=2))
    return 1 if result["findings"] else 0


def _boot(args: argparse.Namespace, root: Path, recipe: boot.Recipe, record: dict[str, object],
          out: Path, simulator: Path, *, recipe_snapshot: bytes, record_snapshot: bytes) -> int:
    configuration = cast("dict[str, str]", record["configuration"])
    image = cast("dict[str, str]", record["image"])
    if configuration["path"] != recipe.configuration or image["path"] != "image.elf":
        raise boot.RefusalError("boot record names different configuration or image paths")
    if int(cast("str", record["tohost"]), 16) != recipe.tohost:
        raise boot.RefusalError("boot record tohost differs from the recipe")
    cfg_bytes = (root / recipe.configuration).read_bytes()
    image_bytes = (out / "image.elf").read_bytes()
    image_sha = image["sha256"]
    if boot.digest_bytes(cfg_bytes) != configuration["sha256"]:
        raise boot.RefusalError("stale configuration: bytes changed before staging")
    if boot.digest_bytes(image_bytes) != image_sha:
        raise boot.RefusalError("stale image: bytes changed before staging")
    try:
        loads = elf_format.read_fixed_loads(image_bytes, allow_empty_loads=True)
    except ValueError as exc:
        raise boot.RefusalError(f"invalid composed ELF: {exc}") from exc
    entries = boot.entries_of(record)
    executable = elf_format.ExecutableImage(tuple(
        (segment.address, segment.data) for segment in loads.segments
        if segment.flags == elf_format.PF_R | elf_format.PF_X))
    if loads.entry != next(iter(entries)):
        raise boot.RefusalError("composed ELF entry must name the first member")
    if any(executable.word(entry) is None for entry in entries):
        raise boot.RefusalError("composed member entries require aligned executable ELF words")
    simulator_sha = boot.digest_file(simulator)
    input_snapshots = ((root / recipe.path, recipe_snapshot), (out / "record.json", record_snapshot))
    if any(path.read_bytes() != snapshot for path, snapshot in input_snapshots):
        raise boot.RefusalError("boot recipe or record changed before staging")
    observation, drift = boot.observe_staged_image(
        simulator, out, cfg_bytes, image_bytes, entries, recipe.tohost,
        inst_limit=recipe.inst_limit, timeout=args.timeout, executable=executable,
        keep_trace=args.keep_trace, strict_trace=True,
        staging_label="staged boot inputs", temporary_prefix="vos-boot-")
    try:
        drift.extend(boot.stale(root, record, out))
        for path, snapshot in input_snapshots:
            if path.read_bytes() != snapshot:
                drift.append(f"boot input {path} changed during the run")
        if boot.digest_file(simulator) != simulator_sha:
            drift.append("boot simulator changed during the run")
    except (boot.RecipeError, OSError) as exc:
        drift.append(f"boot final binding: {exc}")
    projection = observation.projection
    (out / "events.log").write_bytes(projection.event_log())

    findings = boot.run_findings(observation, record) + drift
    refreshed: bool | None = None
    if args.refresh:
        # A reference is taken from a clean run or not at all: a failing boot written into
        # the recipe would make the next identical failure read as a match.
        if findings:
            findings.append("--refresh refused: the expected digests are taken from a clean "
                            "run only")
        else:
            try:
                refreshed = boot.refresh_expected(root, recipe,
                                                  boot.expected_block(observation, image_sha),
                                                  snapshot=recipe_snapshot)
            except boot.RefusalError as exc:
                drift.append(str(exc))
                findings.append(str(exc))
    else:
        findings += boot.against_expected(observation, image_sha, recipe.expected)

    identity, withheld = ((None, "boot inputs changed during the run") if drift
                          else boot.roster_identity(record))
    result: dict[str, object] = {
        "schema_version": boot.SCHEMA_VERSION,
        "record_sha256": boot.digest_bytes(record_snapshot),
        "image_sha256": image_sha,
        "configuration_sha256": configuration["sha256"],
        "simulator_sha256": simulator_sha,
        "returncode": observation.returncode,
        "timed_out": observation.timed_out,
        "wall_seconds": round(observation.wall_seconds, 3),
        "emulator_verdict": projection.verdict,
        "htif_exit": projection.htif_exit,
        **boot.expected_block(observation, image_sha),
        "records": projection.records,
        "roster_identity": identity,
        "roster_identity_withheld": withheld,
        "findings": findings,
        "scope": SCOPE,
    }
    (out / "run.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8",
                                  newline="\n")
    print(f"{'FAIL' if findings else 'ok'} boot run: {recipe.name}, HTIF exit "
          f"{'none' if projection.htif_exit is None else projection.htif_exit}, "
          f"{len(projection.events)} events {projection.event_sha256}, console "
          f"{observation.console_sha256}, {projection.retired} I records, commit "
          f"trace {projection.trace_digest}, {observation.wall_seconds:.2f} s")
    for finding in findings:
        print(f"  {finding}")
    if withheld is not None:
        print(f"  roster identity withheld: {withheld}")
    if refreshed is not None:
        print(f"REFRESH {recipe.path} expected digests {'rewritten' if refreshed else 'unchanged'}")
    print(f"  wrote {out / 'run.json'}; {SCOPE}")
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py boot", description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    roster = sub.add_parser("roster", suggest_on_error=True, help="the contract's roster, and what blocks accepting it")
    roster.add_argument("--roster", default=boot.CONTRACT,
                        help="a roster table or fixture roster (default: the contract's)")
    roster.set_defaults(run=cmd_roster)
    compose = sub.add_parser("compose", suggest_on_error=True, help="compose a recipe's image and boot record")
    run = sub.add_parser("run", suggest_on_error=True, help="boot a composed image on the golden emulator and digest it")
    for command, handler in ((compose, cmd_compose), (run, cmd_run)):
        command.add_argument("recipe", help="a recipe JSON, relative to the repository root")
        command.add_argument("--out", metavar="DIR", help="where the image and records are written and read")
        command.set_defaults(run=handler)
    run.add_argument("--simulator", metavar="PATH", help="the emulator to boot on (default: this lane's)")
    run.add_argument("--refresh", action="store_true",
                     help="write this run's digests into the recipe, from a clean run only")
    run.add_argument("--keep-trace", action="store_true",
                     help="keep the whole commit trace beside the record as trace.log")
    run.add_argument("--timeout", metavar="SECONDS", type=float, default=900.0,
                     help="seconds before a boot counts as never having reported")
    fixed = sub.add_parser("run-fixed", suggest_on_error=True,
                           help="observe an existing fixed-package image without rebuilding its producers")
    fixed.add_argument("recipe", help="fixed-package observation recipe relative to the checkout")
    fixed.add_argument("--out", metavar="DIR", help="where observer logs and run.json are written")
    fixed.add_argument("--simulator", metavar="PATH", help="the emulator to boot on (default: this lane's)")
    fixed.add_argument("--refresh", action="store_true", help="capture expected digests from a clean run")
    fixed.add_argument("--keep-trace", action="store_true", help="retain the complete commit trace")
    fixed.add_argument("--timeout", metavar="SECONDS", type=float, default=900.0,
                       help="maximum run time in seconds")
    fixed.set_defaults(run=cmd_run_fixed)
    replay = sub.add_parser("replay-copy", suggest_on_error=True,
                            help="replay both fixed copy-service layouts and terminal faults on current Sail")
    replay.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
    replay.add_argument("--switcher-ccomp", type=Path, metavar="PATH",
                        help="lower with the qualified compiler and replay the protected client and switcher")
    replay.add_argument("--out", metavar="DIR", required=True,
                        help="fresh checkout-relative directory under out/")
    replay.set_defaults(run=cmd_replay_copy)
    resident = sub.add_parser("probe-resident", suggest_on_error=True,
                              help="check same-version resident reads and compiled traffic controls on Sail")
    integrity = sub.add_parser("probe-integrity", suggest_on_error=True,
                               help="check isolated root-to-object reads from both reopened stores on Sail")
    for command in (resident, integrity):
        command.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
        command.add_argument("--build-source", type=Path, help="original checkout for a shared simulator")
        command.add_argument("--ccomp", type=Path, required=True, help="qualified contained compiler")
        command.add_argument("--out", required=True, help="fresh checkout-relative directory under out/")
        command.set_defaults(run=cmd_probe_storage)
    resident.add_argument("--reclaim", action="store_true", help="relocate, sweep and reuse the two service grants")
    resident.add_argument("--authenticated", action="store_true",
                          help="replay Q39 with real typed lookup, checkpoint and leaf controls")
    resident.add_argument("--checkpoint-recovery", action="store_true",
                          help="check durable copies and read committed redo on both volumes")
    probe = sub.add_parser("probe-roster", suggest_on_error=True,
                           help="capture and replay a signed scalar development image on focused Sail")
    probe.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
    probe.add_argument("--build-source", type=Path, help="original checkout for a shared simulator")
    probe.add_argument("--openssl-root", type=Path, help="verified OpenSSL installation")
    probe.add_argument("--ccomp", type=Path, required=True, help="qualified contained compiler")
    probe.add_argument("--out", required=True, help="fresh checkout-relative directory under out/")
    probe.set_defaults(run=cmd_probe_roster)
    verify = sub.add_parser("verify-roster", suggest_on_error=True,
                            help="verify a pinned roster capture's ML-DSA signature and payload on target")
    verify.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
    verify.add_argument("--build-source", type=Path, help="original checkout for a shared simulator")
    verify.add_argument("--capture", required=True, help="output directory from probe-roster")
    verify.add_argument("--report-sha256", required=True, help="independent SHA-256 from probe-roster")
    verify.add_argument("--out", required=True, help="fresh checkout-relative directory under out/")
    verify.set_defaults(run=cmd_verify_roster)
    grants = sub.add_parser("replay-roster-grants", suggest_on_error=True,
                            help="observe the installed capability slots on a new replay of the signed roster")
    permissions = sub.add_parser("probe-supervisor-grants", suggest_on_error=True,
                                 help="check read-only supervisor grants on unsigned direct kernel tests")
    permissions.add_argument("--authority-stops", action="store_true",
                             help="compare scalar state before each refused store and at trap entry")
    for command in (grants, permissions):
        command.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
        command.add_argument("--build-source", type=Path, help="original checkout for a shared simulator")
        command.set_defaults(run=cmd_replay_roster_grants)
    grants.add_argument("--details", action="store_true", help="include every physical grant observation")
    grants.add_argument("--authority-stops", action="store_true",
                        help="compare scalar register, RAM tag and revocation snapshots with the installation")
    grants.add_argument("--load-refusals", action="store_true",
                        help="check M-mode refusal after changing each installed load separately")
    installed = sub.add_parser("export-roster-copy", suggest_on_error=True,
                               help="recover the installed copy service and its grants from the signed scalar replay")
    certificates = installed.add_mutually_exclusive_group()
    certificates.add_argument("--certificate", action="store_true",
                              help="produce and verify the installed copy block and cost certificate")
    certificates.add_argument("--check-certificate", type=Path, metavar="FILE",
                              help="verify a binary copy certificate against the signed installation")
    installed.set_defaults(run=cmd_export_roster)
    storage = sub.add_parser("export-roster-storage", suggest_on_error=True,
                             help="inspect the installed storage clients and crypto compartment in the signed replay")
    storage.set_defaults(run=cmd_export_roster)
    rebuild = sub.add_parser("rebuild-roster", suggest_on_error=True,
                             help="rebuild and compare the installed products of the retained scalar capture")
    rebuild.add_argument("--ccomp", type=Path, required=True, help="qualified contained compiler")
    rebuild.add_argument("--export-supervisor", action="store_true",
                         help="include the complete installed supervisor, grants and lifecycle observations")
    rebuild.add_argument("--export-members", action="store_true",
                         help="include the installed development members, bootstrap transfers and load inventory")
    rebuild.add_argument("--policy-refusals", type=Path, metavar="BUILD",
                         help="exercise invalid supervisor manifests on this focused simulator build")
    rebuild.add_argument("--build-source", type=Path, help="original checkout for a shared simulator")
    rebuild.set_defaults(run=cmd_rebuild_roster)
    measure = sub.add_parser("measure-copy", suggest_on_error=True,
                             help="measure timed copy-service bursts and executable slot debits on Sail")
    measure.add_argument("--build", type=Path, required=True, help="focused simulator output directory")
    measure.add_argument("--ccomp", type=Path, required=True, help="qualified contained compiler")
    measure.add_argument("--out", required=True, help="fresh checkout-relative directory under out/")
    measure.set_defaults(run=cmd_measure_copy)
    prepare = sub.add_parser("prepare-fixed-fixture", suggest_on_error=True,
                             help="construct two stored fixture packages at two translated layouts")
    prepare.add_argument("--out", metavar="DIR", default="out/fixed-boot-fixture",
                         help="fresh checkout-relative output directory under out/")
    prepare.set_defaults(run=cmd_prepare_fixed_fixture)
    args = parser.parse_args(argv)
    return cast("int", args.run(args))
