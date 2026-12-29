# SPDX-License-Identifier: Apache-2.0
"""Controls for the [target service](../../components/pool/README.md#purecap-pool-acceptance)."""

from collections.abc import Callable

from tests.harness import Case, ensure
from vos import elastic_pool_target as target
from vos.holdfast_packet_caller import _FORWARD, _data_capability


def _refuses(action: Callable[[], object], diagnostic: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(diagnostic in str(error), str(error))
    else:
        raise AssertionError(f"accepted {diagnostic}")


def _entry() -> None:
    registers = dict.fromkeys(range(1, 32), (0, 0))
    registers[1] = (1, _data_capability(target._CODE, 4096, 10) | _FORWARD)
    for reg, (_, base, size, perm) in target._REGIONS.items():
        registers[reg] = (1, _data_capability(base, size, perm) + (size if reg == 2 else 0))
    target._entry(registers, 4096)
    for reg in registers:
        tag, value = registers[reg]
        _refuses(lambda reg=reg, tag=tag, value=value: target._entry({**registers, reg: (1 - tag, value)}, 4096),
                 f"x{reg}:")
    registers[11] = (1, _data_capability(target._ARENA, 512, 2))
    _refuses(lambda: target._entry(registers, 4096), "x11:")


def _history() -> None:
    statuses, grants, _ = target._expected()
    stores: list[tuple[int, int, int, int]] = []
    for index, result in enumerate(statuses):
        if index in (2, 28):
            start = 0 if index == 2 else 48
            stores.extend((target._ARENA + i, 1, 0, 0) for i in range(256))
            stores.extend((target._GRANTS + i, 8, 0, int.from_bytes(grants[i:i + 8], "little"))
                          for i in range(start, start + 48, 8))
        if index in (7, 34):
            stores.append((target._ARENA + 131, 1, 0, 0x52 if index == 7 else 0xa6))
        stores.append((target._HISTORY + index * 8, 8, 0, result))
    ensure(target._observations(stores) == list(statuses), "pristine pool history")
    for address, diagnostic in ((target._ARENA + 250, "zeroing"), (target._GRANTS + 80, "grant fields"),
                                (target._HISTORY + 35 * 8, "status history")):
        bad = stores.copy()
        i = max(i for i, row in enumerate(stores) if row[0] == address)
        a, width, tag, value = bad[i]
        bad[i] = (a, width, tag, value ^ 1)
        _refuses(lambda bad=bad: target._observations(bad), diagnostic)
    _refuses(lambda: target._observations([*stores, (target._ARENA + 131, 1, 0, 0xa6)]), "zeroing")
    _refuses(lambda: target._observations([*stores, (target._GRANTS, 8, 0, 7)]), "publication")


def cases() -> list[Case]:
    return [
        Case("exact bounded pool grants, sentry and cleared registers", _entry),
        Case("whole-class zeroing, fresh identity and refused stale writes", _history),
    ]
