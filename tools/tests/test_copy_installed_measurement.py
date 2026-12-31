# SPDX-License-Identifier: Apache-2.0
"""Exercise the [protected development observations](../vos/copy_installed_measurement.py#analyze)."""

from copy import deepcopy
from dataclasses import replace
from functools import partial
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import copy_installed_measurement as installed
from vos import copy_service, roster_rebuild

_ROOT = TOOLS.parent


def _installed() -> None:
    report = installed.analyze(_ROOT)
    ensure(report["milestone_acceptance"] == "open" and not report["current_execution"]
           and not report["production_admission"] and not report["full_roster"], "overstated installation")
    allocation = report["allocation"]
    retirement, = allocation["retirements"]
    ensure(allocation["teardown_count"] == 1 and retirement["refreshes"] == 1
           and retirement["owned_bytes_cleared"] == 64
           and retirement["request_to_retire_instructions"] == 47620
           and retirement["retire_to_ack_instructions"] == 21870
           and allocation["handler_margin_steps"] == 113699
           and allocation["swept_bytes"] is None and allocation["quarantine_peak_bytes"] is None,
           "incorrect installed retirement or unobserved allocation activity")
    queue = report["ring"]
    ensure(queue["queue_after_call"] == [0, 1, 0] and queue["capacity"] == 64
           and queue["request"] == 7 and queue["payload_bytes"] == 1 and queue["delivered_byte"] == 123
           and queue["wake_requested"] is False and queue["notification_count"] is None
           and queue["activation_cost"] is None and queue["batch_size"] is None,
           "wrong installed request, queue depth or implied costs")
    calls = queue["calls"]
    ensure(queue["public_bytes_exclude"] == ["stack accesses", "ordinary reads of the first 40 ring bytes"]
           and all(0 <= call["stack_displacement_bytes"] <= queue["service_stack_bytes"]
                   for call in calls.values()), "wrong public effect scope or stack limit")
    traffic = report["protected_traffic"]
    ensure(traffic["window_payload_bytes"] == 232 and traffic["window_digests"] == 16
           and traffic["other_digests"] == 14 and traffic["window_domain_queries"] == 10
           and traffic["other_domain_queries"] == 9, "protected traffic outside windows counted twice")
    ensure(sum(row["public_effects"] for row in calls.values()) == 347
           and calls["vos_copy_init_generation"]["public_write_bytes"] == 1546
           and calls["vos_copy_submit"]["public_read_bytes"] == 5
           and calls["vos_copy_take"]["public_read_bytes"] == 1, "installed public effects differ")


def _controls() -> None:
    replay = roster_rebuild._replay(_ROOT, {})
    config = copy_service.configuration(_ROOT)
    changed = deepcopy(replay.report)
    changed["timer_account"]["owned_bytes"] *= 2
    _refused(partial(installed._measure, replace(replay, report=changed), config), "timer account")
    for path, value, reason in (
            (("copy", "calls", 1, "public_effects", 9, 3), 2, "public_effects"),
            (("copy", "calls", 2, "public_effects", 5, 3), 8, "public_effects"),
            (("copy", "calls", 2, "public_effects", 9, 3), 0, "public_effects"),
            (("copy", "calls", 2, "outcome"), "fault", "outcome"),
            (("copy", "calls", 1, "capability_stores"), False, "call counter"),
            (("copy", "calls", 2, "capability_loads"), -1, "call counter"),
            (("copy", "calls", 0, "stack_displacement_bytes"), -1, "call counter"),
            (("copy", "calls", 1, "stack_displacement_bytes"), 1 << 32, "service stack"),
            (("lifecycle", "requests", 2, "words", 1), 1, "request"),
            (("lifecycle", "acknowledgments", 2, "owned_zero"), False, "acknowledgment"),
            (("lifecycle", "acknowledgments", 3, "words", 6), 1, "snapshot"),
            (("lifecycle", "acknowledgments", 4, "words", 10), 4999999, "sample outside"),
            (("lifecycle", "release_instants", 3, "observed"), 4158598, "release"),
            (("lifecycle", "handler_steps_before_padding", 2), 159441, "work account"),
            (("resident", "windows", 0, "calls", "vos_crypto_core_keyed_digest"), 5, "resident window"),
            (("resident", "windows", 1, "calls", "vos_storage_typed_verify_retained_pio"), 2, "resident window"),
            (("resident", "windows", 1, "calls", "vos_crypto_core_domain_binding"), 19, "stage totals")):
        report = deepcopy(replay.report)
        obj: Any = report["observations"]
        for part in path[:-1]:
            obj = obj[part]
        obj[path[-1]] = value
        _refused(partial(installed._measure, replace(replay, report=report), config), reason)


def cases() -> list[Case]:
    return [
        Case("measure lifecycle and protected queue in one signed development replay", _installed),
        Case("refuse mismatched releases, repeated retirement, reply state and protected calls", _controls),
    ]
