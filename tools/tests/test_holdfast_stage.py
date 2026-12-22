# SPDX-License-Identifier: Apache-2.0
"""Check ordered staging observations independently of the development compiler."""

from tests.harness import Case, ensure
from vos import holdfast_stage as stage


def _accesses() -> None:
    plain = stage._expected(trace=False).splitlines()
    normal = stage._expected(trace=True).splitlines()
    extra = stage._expected(trace=True, defect="repeat_read").splitlines()
    ensure(len(normal) == 350 and len(extra) == len(normal), "missing staging observations")
    ensure(plain == stage._expected(trace=False, defect="repeat_read").splitlines(),
           "repeated read must preserve the result and backing bytes")
    ensure(b"W1W2W3W4R5W1R6W2=1/4146470000464748494a" in normal, "wrong prefix or zero suffix")
    ensure(b"W1W2W3W4R5W1R6W2R5=1/4146470000464748494a" in extra, "second source read not detected")
    ensure(b"W1W2W3W4=0/4100000000464748494a" in normal, "invalid length must still clear destination")
    ensure(all(b"R" not in line for line in normal if b"=0/" in line), "refusal touched source")
    for defect in ("wrong_byte", "skip_fill"):
        ensure(plain != stage._expected(trace=False, defect=defect).splitlines(), f"undetected {defect}")


def _sites() -> None:
    sites = (stage._FILL, stage._COPY, stage._LOAD)
    for site in sites:
        for replacement in ("", site * 2):
            try:
                stage._instrument("\n".join(sites).replace(site, replacement), "trace")
            except ValueError as error:
                ensure("access sites" in str(error), str(error))
            else:
                raise AssertionError("instrumentation accepted missing or duplicate staging operations")


def cases() -> list[Case]:
    return [Case("indexed staging access histories", _accesses), Case("unique observation sites", _sites)]
