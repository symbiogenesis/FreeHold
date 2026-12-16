# SPDX-License-Identifier: Apache-2.0
"""Read the input-bound suspended-import fixture and emit its original Wasm bytes."""

import argparse
import json
import re
import sys
from hashlib import sha256
from pathlib import Path
from typing import cast

from vos.jsonutil import unique_object
from vos.pyversion import require_supported

_ROOT = Path(__file__).resolve().parents[2]
_TRIAL = _ROOT / "tools" / "wah-trial"
_MANIFEST = _TRIAL / "suspended-import.json"
_SOURCE = _TRIAL / "resume.c"
_GUEST_ARRAY = re.compile(rb"^static const uint8_t guest\[\] = \{\n(.*?)^\};$", re.MULTILINE | re.DOTALL)


def _guest_byte(token: bytes) -> int:
    if re.fullmatch(rb"'[A-Za-z]'", token):
        return token[1]
    if re.fullmatch(rb"0|[1-9][0-9]*|0x[0-9a-fA-F]+", token):
        return int(token, 0)
    raise ValueError(f"unsupported guest byte literal: {token!r}")


def load_fixture(manifest_bytes: bytes, source_bytes: bytes, *,
                 expected_manifest_sha256: str | None = None) -> tuple[dict[str, object], bytes]:
    """Bind this rehearsal fixture to its C owner and optionally to a saved manifest identity."""
    if (expected_manifest_sha256 is not None
            and sha256(manifest_bytes).hexdigest() != expected_manifest_sha256):
        raise ValueError("fixture manifest SHA-256 differs")
    manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 1 or manifest.get("id") != "suspended-import-gc-roots"):
        raise ValueError("unsupported suspended-import fixture manifest")
    provenance = manifest.get("provenance")
    if (not isinstance(provenance, dict) or provenance.get("kind") != "local-wah-host-comparison"
            or provenance.get("resume_source_sha256") != sha256(source_bytes).hexdigest()):
        raise ValueError("fixture comparison source SHA-256 differs")

    # This reads only the fixed literal initializer in the byte owner.
    arrays = _GUEST_ARRAY.findall(source_bytes)
    if len(arrays) != 1:
        raise ValueError("expected one guest byte array in the comparison source")
    literals = re.sub(rb"//[^\n]*", b"", arrays[0]).strip().removesuffix(b",")
    module = bytes(_guest_byte(token.strip()) for token in literals.split(b","))
    if manifest.get("module_sha256") != sha256(module).hexdigest():
        raise ValueError("fixture Wasm module SHA-256 differs")
    return cast(dict[str, object], manifest), module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wasm", action="store_true", help="write the verified Wasm bytes to stdout")
    parser.add_argument("--manifest-sha256", help="require this previously recorded manifest identity")
    args = parser.parse_args(argv)
    try:
        require_supported(_ROOT)
        manifest_bytes = _MANIFEST.read_bytes()
        manifest, module = load_fixture(manifest_bytes, _SOURCE.read_bytes(),
                                        expected_manifest_sha256=args.manifest_sha256)
        if args.wasm:
            sys.stdout.buffer.write(module)
        else:
            print(json.dumps({"manifest_sha256": sha256(manifest_bytes).hexdigest(), "fixture": manifest},
                             indent=2))
    except (OSError, ValueError) as exc:
        print(f"fixture: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
