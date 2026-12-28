# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the hosted Sail runtime comparison."""

import hashlib
import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from ci import sail_runtime_qualification as runtime
from tests.harness import TOOLS, Case, ensure


def refuses(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(reason in str(error), str(error))
    else:
        raise AssertionError(f"expected refusal: {reason}")


def source_selection() -> None:
    with TemporaryDirectory() as directory, patch.dict(os.environ, {
            "TESTED_REVISION": "a" * 40, "CANDIDATE_REVISION": "", "CANDIDATE_PATCH_SHA256": "",
            "CANDIDATE_PATCH_GZIP_BASE64": ""}):
        root = Path(directory)
        campaign = runtime.Campaign(root / "run", TOOLS.parent)
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b"wrong source")):
            refuses(lambda: campaign.archive("base", runtime.BASE), "archive SHA-256 differs")
        ensure(not (campaign.root / "base").exists(), "bad archive extracted")
        with patch.object(campaign, "archive", return_value=root) as archive:
            os.environ["CANDIDATE_REVISION"] = runtime.CANDIDATE
            refuses(campaign.sources, "patch mode requires")
            archive.assert_not_called()
            os.environ["CANDIDATE_REVISION"] = ""
            for name in runtime.PATHS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            campaign.sources()
            ensure(archive.call_args_list == [
                call("base", runtime.BASE), call("candidate", runtime.CANDIDATE),
                call("locked", campaign.locked["revision"])], "wrong comparison inputs")
            ensure(campaign.report["source_mode"] == "pinned", "wrong source mode")
            with patch.object(campaign, "patched", return_value=root) as patched:
                os.environ.update(CANDIDATE_REVISION="b" * 40, CANDIDATE_PATCH_SHA256="a" * 64,
                                  CANDIDATE_PATCH_GZIP_BASE64="encoded")
                campaign.sources()
                patched.assert_called_once_with(root, "encoded", "a" * 64)
                ensure(campaign.report["source_mode"] == "patch", "mislabelled patch experiment")


def reader_selection() -> None:
    scalar = "   U read_mem\n   U fwrite\n"
    bulk = "   U read_mem_bytes\n   U fflush\n"
    runtime.check_reader(bulk, bulk=True)
    runtime.check_reader(scalar, bulk=False)
    for symbols in ("", scalar, scalar + bulk):
        refuses(lambda symbols=symbols: runtime.check_reader(symbols, bulk=True), "only read_mem_bytes")
    refuses(lambda: runtime.check_reader(bulk, bulk=False), "only read_mem,")


def output_validation() -> None:
    with TemporaryDirectory() as directory:
        output = Path(directory) / "dump.bin"
        size, count = runtime.DUMP_SIZE, runtime.DUMP_ITERATIONS
        cycle = bytes((19 + i * 29) % 256 for i in range(256))
        filled = cycle * 4096 + cycle[:37]
        expected = (filled + bytes(size - len(filled))) * count
        output.write_bytes(expected)
        sample = json.dumps({"bytes": size, "iterations": count, "seconds": 1.25})
        row = runtime.dump_sample(sample, output)
        ensure(row["checksum"] == hashlib.sha256(expected).hexdigest(), "dump SHA-256")
        refuses(lambda: runtime.dump_sample(sample.replace(str(size), "1"), output), "different work")
        refuses(lambda: runtime.dump_sample(sample.replace("1.25", "NaN"), output), "malformed")
        refuses(lambda: runtime.dump_sample('{"seconds":2,' + sample[1:], output), "duplicate")
        with output.open("ab") as stream:
            stream.write(b"!")
        refuses(lambda: runtime.dump_sample(sample, output), "excess dump bytes")
        with output.open("r+b") as stream:
            stream.truncate(len(expected) - 1)
        refuses(lambda: runtime.dump_sample(sample, output), "dump bytes differ")
        output.write_bytes(expected)
        for offset in (65536, size + len(filled), len(expected) - 1):
            with output.open("r+b") as stream:
                stream.seek(offset)
                stream.write(bytes([expected[offset] ^ 1]))
            refuses(lambda: runtime.dump_sample(sample, output), "dump bytes differ")
            output.write_bytes(expected)


def cases() -> list[Case]:
    return [
        Case("source-selection-and-archive-digest", source_selection),
        Case("actual-consumer-reader-selection", reader_selection),
        Case("dump-bytes-and-workload", output_validation),
    ]
