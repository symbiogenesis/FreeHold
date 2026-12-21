# SPDX-License-Identifier: Apache-2.0
"""Join native backup restore observations to the independent disaster save decision."""

import tempfile
from pathlib import Path

from tests import host_c
from tests.harness import Case, ensure
from tests.test_disaster_save import expected_losses

COMPONENTS = Path(__file__).resolve().parents[2] / "components"
BACKUP = COMPONENTS / "backup"
STORAGE = COMPONENTS / "storage"
DRILL = BACKUP / "test" / "disaster_restore.c"


def _controls(scratch: Path, args: list[str], objects: list[str]) -> None:
    source = DRILL.read_text(encoding="utf-8")
    mutations = (
        ("source", "wipe(&source, sizeof(source));", "", "source destruction"),
        ("loss", "survivors.key_present[replica] = 0u;", "", "interrupted staging"),
        ("primary_only", "survivors->key_present[0] ? 0u : 1u", "0u", "interrupted staging"),
        ("split", "(head != NULL && !same_head(head, candidate))", "0", "split heads"),
        ("commit", "ctx.manifest.export_gen != head->commit", "0", "wrong head commit"),
        ("digest", "memcmp(head->digest, digest, sizeof(digest)) != 0", "0", "damaged object"),
        ("stale", "memcpy(bad.heads, latest->heads, sizeof(bad.heads));", "", "authentic stale object"),
        ("lineage", "local->lineage = device->local[store->active_idx].lineage;",
         "local->lineage = head->lineage;", "receiving lineage"),
        ("publish", 'require(pristine(device), "checkpoint published early");',
         'store->active_idx = store->staging_idx; require(pristine(device), "checkpoint published early");',
         "checkpoint published early"),
        ("consent", "return RESTORED;",
         "store->slots[store->active_idx].consent_grant_count = 1u; return RESTORED;", "receiver authority"),
        ("enrolled", "return RESTORED;",
         "store->slots[store->active_idx].fresh[0].enrolled = 1u; return RESTORED;", "fresh authority"),
        ("edit", "return RESTORED;",
         "store->slots[store->active_idx].regions[1].payload[0] ^= 1u; return RESTORED;", "latest edits"),
    )
    for name, anchor, replacement, diagnostic in mutations:
        ensure(source.count(anchor) == 1, f"missing or ambiguous mutation site for {name}")
        host_c._check_mutant(scratch, args, objects, name, source.replace(anchor, replacement, 1),
                             f"disaster restore: {diagnostic}")


def restored_domains() -> set[str]:
    with tempfile.TemporaryDirectory(prefix="disaster-restore-") as tmp:
        scratch = Path(tmp)
        observed: dict[str, set[str]] = {}
        for compiler in ("clang", "gcc"):
            flags = host_c._C17_FLAGS if compiler == "clang" else host_c.SANITIZER_FLAGS
            args = [compiler, *flags, f"-I{BACKUP / 'include'}", f"-I{STORAGE / 'include'}"]
            if compiler == "gcc":
                args.append("-fno-sanitize-recover=all")
            # The existing Merkle calls pass arrays to a const-qualified parameter.
            # GCC diagnoses this as a pre-C23 extension under -pedantic.
            support = [*args, "-Wno-error=pedantic"] if compiler == "gcc" else args
            objects = host_c.compile_support_objects(
                scratch, support, (STORAGE / "src" / "crypto_core.c", BACKUP / "src" / "backup.c"))
            binary = scratch / compiler
            built = host_c._run([*args, str(DRILL), *objects, "-o", str(binary)])
            ensure(built.returncode == 0, f"{compiler} recovery build failed: {built.stderr}")
            ran = host_c._run([str(binary)])
            ensure(ran.returncode == 0 and not ran.stderr, f"{compiler} recovery failed: {ran.stderr}")
            lines = ran.stdout.splitlines()
            domains = {line.removeprefix("restored ") for line in lines if line.startswith("restored ")}
            ensure(len(lines) == len(domains) > 0, f"repeated or malformed observations: {lines}")
            observed[compiler] = domains
            if compiler == "gcc":
                _controls(scratch, args, objects)
        ensure(observed["clang"] == observed["gcc"], f"compiler disagreement: {observed}")
        return observed["clang"]


def _check() -> None:
    observed = restored_domains()
    expected = expected_losses()
    ensure(observed == expected, f"recovered after {observed}, promised {expected}")


def cases() -> list[Case]:
    return [Case("native_loss_and_replacement", _check, lane="guest")]
