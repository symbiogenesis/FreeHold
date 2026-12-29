# SPDX-License-Identifier: Apache-2.0
"""Check the current-copy join against the independently retained ELF and RAM history."""

import gzip
import tempfile
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import asm, compiler_provenance, copy_activation, copy_package, image
from vos import composition_copy as product
from vos import composition_copy_handoff as handoff
from vos.receipts import digest_bytes


def _images() -> None:
    root = TOOLS.parent
    inputs: dict[Path, bytes] = {}
    cleanup, _ = product._retained_report(root, inputs, handoff._CLEANUP, handoff._CLEANUP_SHA256)
    target, _ = product._retained_report(
        root, inputs, Path(product.QUALIFIED_ACTIVATION).with_name(copy_package.TARGET_RECORD).as_posix(),
        product.QUALIFIED_ACTIVATION_SHA256)
    assembly = target["assembly_observation"]
    lower = gzip.decompress((root / handoff._CLEANUP).with_name("success.elf.gz").read_bytes())
    service = image.read_fixed_loads(lower).segments[2]
    extent = assembly["sections"][".text"]
    body = service.data[:extent["bytes"]]
    ensure(digest_bytes(body) == extent["sha256"], "historical body differs from the qualified lowering")
    offsets = assembly["public_entry_offsets"]
    layout: product._Layout = {
        "regions": [{"offset": 0, "length": len(body), "permissions": "rx",
                     "sha256": digest_bytes(body), "hex": body.hex()}],
        "public_entry_offsets": offsets,
        "checked_code_bases": [cleanup["results"][name]["service_base"] for name in ("lower", "upper")]}
    run = partial(handoff._images, root, inputs)
    generation = cleanup["generation"]
    layouts, images = run(layout, generation, cleanup)
    ensure(images["lower.elf"] == lower and digest_bytes(images["upper.elf"])
           == cleanup["results"]["upper"]["image_sha256"], "reconstruction must preserve both complete images")
    for name, item in layouts.items():
        ensure(item["public_abi_addresses"] == {
            entry: item["loads"][2]["base"] + offset for entry, offset in offsets.items()},
            "every ABI address is relative to the service")
        ensure(set(item["terminal_controls"]) == set(copy_activation.CALLS), "incomplete fault population")
        observed = item["raw_replay"]
        if name == "lower":
            ensure(observed["memory"]["tagged_reads"] > 0 and observed["retired_service_offsets"]
                   and all(item["slots"][role]["packed"] == grant["packed"]
                           for role, grant in observed["observed"]["grants"].items()),
                   "predicted grant bits must match actual execution and spilled tags")
            failure = item["terminal_controls"][copy_activation.CALLS[0]]["raw_replay"]
            ensure(failure["observed"]["htif_exit"] == 156, "replay a terminal fault through scrub")
        else:
            ensure(observed is None and all(row["raw_replay"] is None
                                            for row in item["terminal_controls"].values()),
                   "digest comparisons cannot supply missing traces")
    _refused(partial(run, layout, generation + 1, cleanup), "generation")
    changed: product._Layout = {**layout, "public_entry_offsets": {**offsets, "vos_copy_take": 0}}
    _refused(partial(run, changed, generation, cleanup), "current product")
    altered = dict(cleanup["results"])
    altered["lower"] = {**altered["lower"], "replay_sha256": "0" * 64}
    _refused(partial(run, layout, generation, {**cleanup, "results": altered}), "trace differs")
    with patch.object(copy_activation, "fault_control", return_value=body):
        _refused(partial(run, layout, generation, cleanup), "image differs")


def _memory() -> None:
    replay = partial(handoff._memory, image.LoadSegment(0x100, 6, bytes(range(8))))
    tagged = "W 100 8 1 0011223344556677"
    clear = "W 102 1 0 00"
    result = replay(["R 100 8 0 0706050403020100", tagged, "R 100 8 1 0011223344556677",
                     clear, "R 100 8 0 0011223344006677"])
    ensure(result["reads"] == 3 and result["tagged_reads"] == 1,
           "initial bytes, tagged spill and partial overwrite must be replayed in order")
    for records, reason in (
            ([tagged], "retained tagged"),
            ([tagged, clear, "R 100 8 1 0011223344006677"], "bytes or tag"),
            ([tagged, "R 100 8 0 0011223344556677", clear], "bytes or tag"),
            (["R 100 4 0 03020101"], "bytes or tag"),
            (["W 108 8 0 00"], "invalid"),
            (["W 100 4 1 00"], "invalid"),
            (["W 101 2 0 00"], "invalid"),
            (["R unexpected"], "malformed")):
        _refused(partial(replay, records), reason)


def _words() -> None:
    assembler = asm.Assembler(".text\n_start:\n    addi x1, x0, 1\n", "copy inventory")
    (text, _), _, _ = assembler.assemble(record_sites=True)
    body = bytes(text.data)
    placed = body + bytes.fromhex("73001000")
    trial = partial(handoff._words, body, text.addr)
    site, = assembler.sites
    ensure(trial([site], placed)["opcodes_by_word"] == ["addi", "ebreak"], "account for the guard")
    _refused(partial(trial, [], placed), "population")
    _refused(partial(trial, [site], body + body), "breakpoint")
    _refused(partial(trial, [replace(site, address=site.address + 4)], placed), "site differs")
    _refused(partial(trial, [replace(site, word=site.word ^ 1)], placed), "site differs")


def _compiler() -> None:
    root = TOOLS.parent
    target, _ = product._retained_report(
        root, {}, Path(product.QUALIFIED_ACTIVATION).with_name(copy_package.TARGET_RECORD).as_posix(),
        product.QUALIFIED_ACTIVATION_SHA256)
    receipt = (target["compiler_provenance"], target["compiler_receipts_sha256"])
    run = partial(handoff._qualified, root, {}, Path("ccomp"))
    with (patch.object(compiler_provenance, "read", return_value=receipt) as read,
          patch.object(copy_package, "_target_inputs", return_value=([], target["compiler_inputs_sha256"]))):
        run(target)
        read.assert_called_once_with(Path("ccomp"), compiler_provenance.q39_lock(root))
        for key, phrase in (("compiler_provenance", "qualified"),
                            ("compiler_receipts_sha256", "receipts"), ("compiler_inputs_sha256", "inputs")):
            _refused(partial(run, {**target, key: {}}), phrase)


def _publication() -> None:
    with tempfile.TemporaryDirectory(prefix="copy-export-") as directory:
        root = Path(directory).resolve()
        destination = root / "out" / "copy"
        files = {"lower.elf": b"caller", "upper.elf": b"translated"}
        write = partial(handoff._publish, root, "out/changed", files, b"report")

        def substitute() -> None:
            (root / "out/changed/lower.elf").write_bytes(b"xxxxxx")

        _refused(partial(write, substitute), "output changed")
        ensure(not (root / "out/changed/handoff.json").exists(), "no receipt after staging drift")
        handoff._publish(root, "out/copy", files, b"report", lambda: None)
        ensure({path.name: path.read_bytes() for path in destination.iterdir()} == {**files, "handoff.json": b"report"},
               "publish a receipt for the complete candidate")
        _refused(partial(handoff.export, root, Path(__file__), root, "out/copy"), "fresh output")
        _refused(partial(handoff.export, root, Path(__file__), root, "wrong"), "under out")


def cases() -> list[Case]:
    return [Case("copy-handoff-exact-images-private-authority-and-refusals", _images),
            Case("copy-handoff-initializer-spills-and-tag-history", _memory),
            Case("copy-handoff-site-population-and-guards", _words),
            Case("copy-handoff-compiler-inputs-and-provenance", _compiler),
            Case("copy-handoff-atomic-publication", _publication)]
