# SPDX-License-Identifier: Apache-2.0
"""Compose fixed native artifacts, typed graphs and source-bound projections."""

import argparse
import json
import sys
from pathlib import Path

from vos import (
    asm,
    composer,
    composition_copy,
    composition_copy_activation,
    composition_copy_handoff,
    composition_copy_install,
    composition_copy_member,
    composition_copy_probe,
    composition_copy_roster,
    composition_mmode,
    composition_staged,
    corpus,
    env,
    fixed_composition,
    island_binding,
    source_bindings,
)
from vos import composition as production
from vos.atomic import atomic_path


def _output(root: Path, relative: str, data: bytes) -> None:
    path = root / relative
    if (Path(relative).is_absolute() or ".." in Path(relative).parts
            or not path.resolve().is_relative_to(root.resolve())):
        raise composer.ComposerError("output path must stay inside the repository")
    if not path.resolve().is_relative_to((root / "out").resolve()):
        raise composer.ComposerError("generated composer output belongs under out/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _artifacts(root: Path, path: Path, data: bytes) -> dict[str, dict[str, str]]:
    """Resolve the producer's slot-to-path map without accepting reported digests."""
    value = production._decode_json(path, data)
    if not isinstance(value, dict):
        raise production.CompositionError("artifact paths: expected an object mapping slots to paths")
    result: dict[str, dict[str, str]] = {}
    for slot, relative in value.items():
        if not isinstance(slot, str) or not isinstance(relative, str):
            raise production.CompositionError("artifact paths: expected string slots and paths")
        result[slot] = production.reference(root, relative)
    return result


def _reference_paths(value: object) -> list[str]:
    """Collect existing source references without reproducing composition fields."""
    if isinstance(value, dict):
        if set(value) == {"path", "sha256"} and isinstance(value["path"], str):
            return [value["path"]]
        return [path for child in value.values() for path in _reference_paths(child)]
    if isinstance(value, list):
        return [path for child in value for path in _reference_paths(child)]
    return []


def _record_destination(root: Path, output: str, inputs: set[str]) -> Path:
    destination = production._path(root, output)
    protected = {production._path(root, path) for path in inputs}
    if destination in protected or (destination.exists() and any(
            destination.samefile(path) for path in protected)):
        raise production.CompositionError("build record output would overwrite an input or product")
    if not destination.is_relative_to((root / "out").resolve()):
        raise production.CompositionError("generated composer output belongs under out/")
    return destination


def _build_record(root: Path, args: argparse.Namespace) -> None:
    """Bind or check the actual published projections and produced byte files."""
    projection_paths = {name: f"{args.projections}/{name}" for name in production.OUTPUTS}
    checking = args.command == "check-build-record"
    transport = args.record if checking else args.artifacts
    snapshots = {relative: production._path(root, relative).read_bytes()
                 for relative in (transport, args.graph, *projection_paths.values())}
    outputs = {name: snapshots[relative] for name, relative in projection_paths.items()}
    graph = snapshots[args.graph]

    def recheck_transport() -> None:
        for relative, data in snapshots.items():
            if production._path(root, relative).read_bytes() != data:
                raise production.CompositionError(f"stale build record input: {relative}")

    if checking:
        image = production.reference(root, args.image)
        record = production._decode_json(root / transport, snapshots[transport])
        if args.installed_layout or args.installed_assembly or args.installed_copy:
            inspect = (composition_copy_roster.inspect if args.installed_copy else
                       production.inspect_installed_assembly if args.installed_assembly else
                       production.inspect_installed_layout)
            layout = inspect(root, args.source, record, outputs, graph, image)
            recheck_transport()
            print(composer.canonical_bytes(layout).decode(), end="")
            return
        production.validate_build_record(root, args.source, record, outputs, graph, image)
        recheck_transport()
        print("ok composer: production build record binds current bytes; admission remains open")
        return
    artifacts = _artifacts(root, root / transport, snapshots[transport])
    if args.command == "compose-assembly":
        blob = production.assembly_image(root, args.source, outputs, graph, artifacts)
        binding = json.loads(outputs["manifest.json"])["binding"]
        source = production._json(production._path(root, args.source), binding["input"]["sha256"])
        inputs = {args.source, *snapshots, *(ref["path"] for ref in artifacts.values()),
                  *_reference_paths(binding), *_reference_paths(source)}
        destination = _record_destination(root, args.image, inputs)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with atomic_path(destination) as pending:
            pending.write_bytes(blob)
            staged = {"path": pending.relative_to(root.resolve()).as_posix(), "sha256": production.digest(blob)}
            candidate = production.build_record(root, args.source, outputs, artifacts, staged, graph)
            recheck_transport()
            if _record_destination(root, args.image, inputs) != destination:
                raise production.CompositionError("assembly image destination changed before publication")
            if pending.read_bytes() != blob:
                raise production.CompositionError("pending assembly image differs from composed bytes")
        print(json.dumps({"image": args.image, "image_sha256": staged["sha256"],
                          "graph_sha256": candidate["graph_sha256"], "production_admission": False,
                          "final_target_acceptance": False}, indent=2))
        return
    image = production.reference(root, args.image)
    record = production.build_record(root, args.source, outputs, artifacts, image, graph)
    bound_source = production._json(production._path(root, args.source),
                                    json.loads(outputs["manifest.json"])["binding"]["input"]["sha256"])
    inputs = {args.source, args.image, *snapshots, *(ref["path"] for ref in artifacts.values()),
              *_reference_paths(record["binding"]), *_reference_paths(bound_source)}
    destination = _record_destination(root, args.output, inputs)
    expected = composer.canonical_bytes(record)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with atomic_path(destination) as pending:
        pending.write_bytes(expected)
        production.validate_build_record(root, args.source, record, outputs, graph, image)
        recheck_transport()
        if _record_destination(root, args.output, inputs) != destination:
            raise production.CompositionError("build record destination changed before publication")
        if pending.read_bytes() != expected:
            raise production.CompositionError("pending build record differs from canonical bytes")
    print(json.dumps({"output": args.output, "image_sha256": image["sha256"],
                      "graph_sha256": record["graph_sha256"],
                      "production_admission": False}, indent=2))


def _review(root: Path, args: argparse.Namespace) -> None:
    def load(source: str) -> composer.Evaluation:
        if not args.production:
            return composer.evaluate(composer.load_document(root, source))
        return production.review_graph(root, source)

    current = load(args.source)
    if args.graph is not None:
        current.validate(production._path(root, args.graph).read_bytes())
    previous = load(args.previous) if args.previous is not None else None
    before = previous.routes if previous is not None else {}
    after = current.routes
    keys = sorted(before.keys() | after.keys())
    if args.member_version is not None and (args.resolve is None or args.previous or args.json):
        raise composer.ComposerError("--member-version requires a single --resolve request without --previous or --json")
    if args.resolve is not None:
        source, intent, target, world, limit, authority = args.resolve
        key = int(source), intent, int(target), int(world)
        if args.member_version is not None:
            print(composer.member_initializer(after, key, int(limit), int(authority), args.member_version))
            return
        composer.resolve(after, key, int(limit), int(authority))
        keys = [key]
    changes = [key for key in keys if before.get(key) != after.get(key)]
    if args.json:
        print(json.dumps({"graph_sha256": current.sha256,
                          "previous_sha256": previous.sha256 if previous is not None else None,
                          "production_admission": False,
                          "routes": [after[k].describe() for k in keys if k in after],
                          "changes": [{"key": k,
                                       "before": before[k].describe() if k in before else None,
                                       "after": after[k].describe() if k in after else None}
                                      for k in changes] if previous is not None else []}, indent=2))
        return
    print(f"Graph {current.sha256} (declaration review only)")
    if previous is not None:
        print(f"Compared with {previous.sha256}")
    for route_key in keys:
        origin, intent, output, world = route_key
        print(f"{intent} {origin} -> {output} in world {world}")
        if previous is not None and route_key not in changes:
            print("  unchanged")
        for label, routes in (("before", before), ("current", after)):
            if label == "before" and (previous is None or route_key not in changes):
                continue
            route = routes.get(route_key)
            if route is None:
                print(f"  {label} absent")
                continue
            for item in route.candidates:
                mark = "selected" if item == route.selected else "alternative"
                print(f"  {label} {mark} {item.owner} -> {item.target} format {item.format} "
                      f"authority {item.authority} limit {item.limit} ring {item.ring} "
                      f"[{item.identity(route_key)}]")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py composer", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    package_store = commands.add_parser("package-store", suggest_on_error=True,
                                       help="store a fixed native artifact and its exact content objects")
    package_store.add_argument("source", help="fixed package declaration")
    package_store.add_argument("--store", metavar="DIR", default="out/native-packages",
                               help="fixed package store (default %(default)s)")
    package_store.add_argument("--producer-image", metavar="ELF",
                               help="existing one-package ELF to bind before storing")
    package_store.add_argument("--producer-base", metavar="ADDRESS", type=lambda value: int(value, 0),
                               help="package base in the producer ELF (decimal or 0x-prefixed)")
    fixed = commands.add_parser("compose-fixed", suggest_on_error=True,
                               help="compose stored fixed package bytes without re-lowering")
    fixed.add_argument("source", help="fixed composition recipe")
    fixed.add_argument("--store", metavar="DIR", default="out/native-packages",
                       help="fixed package store (default %(default)s)")
    fixed.add_argument("--output", metavar="FILE", required=True, help="composed ELF image under out/")
    fixed_check = commands.add_parser("check-fixed", suggest_on_error=True,
                                     help="check existing fixed package image bytes without rebuilding")
    fixed_check.add_argument("source", help="fixed composition recipe")
    fixed_check.add_argument("--store", metavar="DIR", default="out/native-packages",
                             help="fixed package store (default %(default)s)")
    fixed_check.add_argument("--image", metavar="ELF", required=True,
                             help="existing fixed image to check")
    emit = commands.add_parser("compose", suggest_on_error=True, help="emit canonical graph bytes from a descriptor document")
    emit.add_argument("source", help="descriptor document")
    review = commands.add_parser("routes", suggest_on_error=True, help="review typed handlers and changes")
    review.add_argument("source", help="descriptor document or production source with --production")
    review.add_argument("--production", action="store_true", help="rebuild from checked package sources")
    review.add_argument("--previous", help="compare with this earlier source of the same kind")
    review.add_argument("--graph", help="require exact agreement with these graph bytes")
    review.add_argument("--resolve", nargs=6, metavar=("INPUT", "INTENT", "OUTPUT", "WORLD", "LIMIT", "AUTHORITY"))
    review.add_argument("--member-version", type=int, metavar="VERSION",
                        help="emit a C host member route for a reviewed read-only conversion")
    review.add_argument("--json", action="store_true")
    emit.add_argument("--output", metavar="FILE", required=True, help="canonical graph file under out/")
    fixture = commands.add_parser("fixture", suggest_on_error=True, help="emit the reference's synthetic descriptor document")
    fixture.add_argument("--output", metavar="FILE", required=True,
                         help="synthetic descriptor file under out/")
    commands.add_parser("bind-sources", suggest_on_error=True, help="regenerate declared composer/admission source inventories")
    project = commands.add_parser("project", suggest_on_error=True, help="emit checked production composition projections")
    project.add_argument("source", help="production composition declaration")
    project.add_argument("--output", metavar="DIR", required=True,
                         help="directory for the generated projections")
    island = commands.add_parser("island-binding", suggest_on_error=True,
                                 help="check composition island bindings and emit the devicetree node")
    island.add_argument("source", help="composition declaration containing island bindings")
    island.add_argument("--standalone", action="store_true", help="wrap the node in a complete DTS")
    staged = commands.add_parser("bind-staged-boot-chain", suggest_on_error=True, help="inspect retained boot products into a historical candidate")
    staged.add_argument("source", help="production composition declaration")
    staged.add_argument("--output", metavar="FILE", required=True, help="historical boot-chain candidate file")
    products = commands.add_parser("export-staged-boot-products", suggest_on_error=True, help="export inspected normal-stage product identities")
    products.add_argument("source", help="historical boot-chain candidate")
    products.add_argument("--output", metavar="FILE", required=True, help="boot-product catalog file")
    mmode = commands.add_parser("export-staged-mmode", suggest_on_error=True, help="export complete retained M-mode stage bytes with unresolved installed mapping")
    mmode.add_argument("source", help="historical boot-chain candidate")
    mmode.add_argument("--products", metavar="FILE", required=True, help="boot-product catalog")
    mmode.add_argument("--output", metavar="FILE", required=True, help="M-mode export record file")
    copy = commands.add_parser("export-staged-copy", suggest_on_error=True,
                               help="reassemble a retained copy-service development product")
    copy.add_argument("archive", type=Path, help="native retained Q25bb archive directory")
    copy.add_argument("--check-placement", action="append", type=lambda value: int(value, 0),
                      help="check unchanged RX bytes and symbol offsets at a translated base (repeatable)")
    qualified_copy = commands.add_parser("export-qualified-copy", suggest_on_error=True,
                                         help="replay the retained Q39-qualified copy-service product")
    qualified_copy.add_argument("prepared", type=Path, help="retained copy-package input directory")
    qualified_copy.add_argument("target", type=Path, help="retained copy-package target directory")
    handoff = commands.add_parser("export-copy-handoff", suggest_on_error=True,
                                  help="lower current copy sources and join the retained private caller")
    handoff.add_argument("--ccomp", metavar="PATH", required=True, type=Path,
                         help="contained compiler executable")
    handoff.add_argument("--output", metavar="DIR", required=True, help="fresh directory under out/")
    installation = commands.add_parser("export-copy-install", suggest_on_error=True,
                                       help="check the standalone copy installation against retained Sail executions")
    installation.add_argument("--switched", action="store_true",
                              help="reconstruct the unprivileged client and protected switcher campaign")
    destination = installation.add_mutually_exclusive_group()
    destination.add_argument("--output", metavar="FILE", help="publish a canonical report under out/")
    destination.add_argument("--check", help="check an existing canonical report under out/")
    member = commands.add_parser("export-copy-member", suggest_on_error=True,
                                 help="place the protected copy product in a roster assembly candidate")
    member.add_argument("source", help="production composition declaration")
    member.add_argument("--placement", required=True, choices=("lower", "upper"),
                        help="select the qualified service code placement")
    member.add_argument("--output", metavar="DIR", required=True, help="fresh directory under out/")
    probe = commands.add_parser("probe-copy-member", suggest_on_error=True,
                                help="execute the copy roster entry in the protected fixture")
    probe.add_argument("--build", type=Path, required=True, help="focused simulator build directory")
    probe.add_argument("--build-source", type=Path, help="source checkout for a shared simulator build")
    probe.add_argument("--output", metavar="DIR", required=True, help="fresh directory under out/")
    activation = commands.add_parser("inspect-copy-activation", suggest_on_error=True,
                                     help="inspect the exact retained copy-service ELF and Sail handoff")
    activation.add_argument("elf", type=Path, help="retained copy-service ELF image")
    activation.add_argument("trace", type=Path, help="Sail execution trace")
    activation.add_argument("--require-contained-code", action="store_true",
                            help="refuse executable authority extending beyond the loaded caller or service")
    for command in (copy, qualified_copy):
        code_object = command.add_mutually_exclusive_group()
        code_object.add_argument("--code-object", help="publish the exact raw development code object under out/")
        code_object.add_argument("--check-code-object", help="check an existing raw development code object under out/")
        code_object.add_argument("--check-composed", nargs=3, metavar=("RECIPE", "STORE", "ELF"),
                                 help="check retained copy-service code and ABI in a composed fixed-package ELF")
        if command is qualified_copy:
            code_object.add_argument("--check-production", nargs=4, metavar=("SOURCE", "RECORD", "GRAPH", "ELF"),
                                     help="bind qualified copy-service code and ABI to a production composition ELF")
        command.add_argument("--configuration", help="check composed package placement against this target memory map")
    select = commands.add_parser("check-staged-boot-product", suggest_on_error=True, help="replay a retained product selection against actual bytes")
    select.add_argument("source", help="historical boot-chain candidate")
    select.add_argument("--products", metavar="FILE", required=True, help="boot-product catalog")
    select.add_argument("--slot", metavar="NAME", required=True,
                        help="artifact slot in the boot product")
    select.add_argument("--unit", metavar="NAME", required=True, help="unit in the selected slot")
    select.add_argument("--artifact", metavar="FILE", required=True,
                        help="consumer file to compare with the selected unit")
    check_project = commands.add_parser("check-project", suggest_on_error=True, help="regenerate and compare production projections")
    check_project.add_argument("source", nargs="?", default=production.EXAMPLE,
                               help="production composition declaration")
    check_project.add_argument("--output", metavar="DIR", default=production.GENERATED,
                               help="directory of projections to check")
    for command, help_text in (
            ("compose-assembly", "write a placed assembly ELF with its graph and supervisor manifest"),
            ("build-record", "bind published projections and produced artifacts to the final image"),
            ("check-build-record", "revalidate a saved production build record against current bytes")):
        build = commands.add_parser(command, suggest_on_error=True, help=help_text)
        build.add_argument("source", help="production composition declaration")
        build.add_argument("--projections", metavar="DIR", default=production.GENERATED,
                           help="published projection directory")
        build.add_argument("--graph", metavar="FILE", required=True, help="canonical graph bytes")
        build.add_argument("--image", metavar="ELF", required=True,
                           help="output ELF under out/" if command == "compose-assembly" else "existing ELF image")
        if command != "check-build-record":
            build.add_argument("--artifacts", metavar="FILE", required=True,
                               help="JSON object mapping runtime slots to paths")
            if command == "build-record":
                build.add_argument("--output", metavar="FILE", required=True,
                                   help="build record file under out/")
        else:
            build.add_argument("--record", metavar="FILE", required=True,
                               help="saved production build record")
            observation = build.add_mutually_exclusive_group()
            observation.add_argument("--installed-layout", action="store_true",
                                     help="inventory all physical loads against a fully placed boot recipe")
            observation.add_argument("--installed-assembly", action="store_true",
                                     help="also compare reassembled bound products with every member load")
            observation.add_argument("--installed-copy", action="store_true",
                                     help="check all assembled products and reconstruct the qualified copy member")
    promote = commands.add_parser("promote", suggest_on_error=True, help="check production admission readiness (currently refused)")
    promote.add_argument("source", help="production composition declaration")
    commands.add_parser("compare", suggest_on_error=True, help="compare the executable filter with source predicate readings")
    commands.add_parser("prove", suggest_on_error=True, help="compile finite equalities in the native guest lane")
    args = parser.parse_args(argv)
    root = corpus.find_root()
    try:
        if args.command == "routes":
            _review(root, args)
            return 0
        if args.command == "island-binding":
            source = production._path(root, args.source)
            sys.stdout.buffer.write(island_binding.project(root, source.read_bytes(), standalone=args.standalone))
            return 0
        if args.command == "package-store":
            print(json.dumps(fixed_composition.publish_package(
                root, args.source, args.store, producer_image=args.producer_image,
                producer_base=args.producer_base), indent=2))
            return 0
        if args.command == "compose-fixed":
            print(json.dumps(fixed_composition.compose(root, args.source, args.store, args.output), indent=2))
            return 0
        if args.command == "check-fixed":
            print(json.dumps(fixed_composition.validate(root, args.source, args.store, args.image), indent=2))
            return 0
        if args.command == "bind-sources":
            print(json.dumps({"source_bindings": source_bindings.emit(root)}, indent=2))
            return 0
        if args.command == "bind-staged-boot-chain":
            print(json.dumps(composition_staged.bind_boot_chain(root, args.source, args.output), indent=2))
            return 0
        if args.command == "export-staged-boot-products":
            record = composition_staged.export_boot_products(root, args.source, args.output)
            print(json.dumps({"output": args.output, "products": record["products"],
                              "production_admission": False, "final_target_acceptance": False}, indent=2))
            return 0
        if args.command == "export-staged-mmode":
            record = composition_mmode.export_mmode(root, args.source, args.products, args.output)
            print(json.dumps({"output": args.output, "member": record["member"],
                              "payload": record["payload"], "installed_mapping": record["installed_mapping"],
                              "production_admission": False, "final_target_acceptance": False}, indent=2))
            return 0
        if args.command == "export-copy-handoff":
            work = env.load(toolchain=False).lane_root / "copy-handoff"
            with env.hold_lock(work, "standalone copy handoff"):
                summary = composition_copy_handoff.export(root, args.ccomp, work, args.output)
            print(composer.canonical_bytes(summary).decode(), end="")
            return 0
        if args.command == "export-copy-install":
            summary = composition_copy_install.export(root, output=args.output, existing=args.check,
                                                      switched=args.switched)
            print(composer.canonical_bytes(summary).decode(), end="")
            return 0
        if args.command == "export-copy-member":
            summary = composition_copy_member.export(root, args.source, args.placement, args.output)
            print(composer.canonical_bytes(summary).decode(), end="")
            return 0
        if args.command == "probe-copy-member":
            lane = env.load().lane_root
            summary = composition_copy_probe.run(root, lane, args.build, args.build_source, args.output)
            print(composer.canonical_bytes(summary).decode(), end="")
            return 0
        if args.command == "inspect-copy-activation":
            report = composition_copy_activation.inspect(
                root, args.elf, args.trace, require_contained_code=args.require_contained_code)
            print(composer.canonical_bytes(report).decode(), end="")
            return 0
        if args.command in ("export-staged-copy", "export-qualified-copy"):
            if args.configuration is not None and args.check_composed is None:
                raise production.CompositionError("--configuration requires --check-composed")
            composed = (None if args.check_composed is None else
                        composition_copy.ComposedImage(*args.check_composed, configuration=args.configuration))
            if args.command == "export-qualified-copy":
                production_image = (None if args.check_production is None else
                                    composition_copy.ProductionImage(*args.check_production))
                record = composition_copy.export_qualified(
                    root, args.prepared, args.target, code_object=args.code_object,
                    check_code_object=args.check_code_object, composed_image=composed,
                    production_image=production_image)
            else:
                record = composition_copy.export(root, args.archive, code_object=args.code_object,
                                                 check_code_object=args.check_code_object,
                                                 check_placements=args.check_placement or (), composed_image=composed)
            print(composer.canonical_bytes(record).decode(), end="")
            return 0
        if args.command == "check-staged-boot-product":
            result = composition_staged.select_boot_product(
                root, args.source, args.products, args.slot, args.unit, args.artifact)
            print(json.dumps(result, indent=2))
            return 0
        if args.command in ("compose-assembly", "build-record", "check-build-record"):
            _build_record(root, args)
            return 0
        if args.command == "project":
            result = production.emit(root, args.source, args.output)
            print(json.dumps({"output": args.output, "projections": result,
                              "production_admission": False}, indent=2))
            return 0
        if args.command == "check-project":
            production.check(root, args.source, args.output)
            print("ok composer: production composition projections reproduce; admission remains open")
            return 0
        if args.command == "promote":
            production.require_production(root, args.source)
        if args.command == "compose":
            result = composer.evaluate(composer.load_document(root, args.source))
            _output(root, args.output, result.data)
            print(json.dumps({"output": args.output, "graph_sha256": result.sha256,
                              "accepted_edges": len(result.graph.graph_edges),
                              "refused_edges": len(result.refused),
                              "generation_admission": "separate"}, indent=2))
            return 0
        if args.command == "fixture":
            composition = composer.reference_fixture(root)
            _output(root, args.output, composer.canonical_bytes(composer.document(composition)))
            print(f"ok composer: emitted synthetic descriptors to {args.output}")
            return 0
        result = (composer.prove_reference(root) if args.command == "prove"
                  else composer.compare_reference(root))
        print(json.dumps(result, indent=2))
        return 0 if result["passed"] else 1
    except (OSError, ValueError, asm.AsmError) as error:
        print(f"FAIL composer: {error}")
        return 1
