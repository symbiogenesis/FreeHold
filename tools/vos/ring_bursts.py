# SPDX-License-Identifier: Apache-2.0
"""Check [end-of-burst progress](../../docs/implementation/contracts/roster-measurement.md#partial-batches-at-the-end-of-a-burst) against measured drains."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos import ring_measurement as measurement
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from vos.jsonc import Json


@dataclass(frozen=True)
class _Policy:
    batch: int
    deadline: int
    failure: bool


def _burst(raw: Json, ring: measurement.RingSummary, policy: _Policy, window: measurement.Window,
           available: dict[int, measurement.Activation]) -> tuple[tuple[int, str, bool], int, int]:
    """Match one isolated burst to its charged activation and exact request identities."""
    row = measurement._object(raw, {"events", "withhold_credits"}, "burst")
    withheld = row["withhold_credits"]
    if type(withheld) is not bool:
        raise ValueError("withhold_credits must be boolean")
    markers: dict[str, int] = {}
    published: dict[str, int] = {}
    serviced: set[str] = set()
    terminal: set[str] = set()
    longest = 0
    first = -1
    previous = window.start_tick
    for order, event in enumerate(measurement._array(row["events"], "events", nonempty=True)):
        if not isinstance(event, dict):
            raise ValueError("invalid progress event")
        kind = measurement._name(event.get("kind"), "progress kind")
        marker = kind in {"arm", "recheck", "hint", "credit"}
        fields = {"kind", "tick"} if marker else {"kind", "tick", "request_id"}
        measurement._object(event, fields, kind)
        tick = measurement._number(event["tick"], "progress tick")
        if not previous <= tick < window.end_tick:
            raise ValueError("progress events out of order or outside capture")
        previous = tick
        if marker:
            if kind in markers or (withheld and kind == "credit"):
                raise ValueError(f"unexpected or repeated {kind}")
            markers[kind] = order
            continue
        request = measurement._name(event["request_id"], "request_id")
        if kind == "publish":
            if request in published or serviced:
                raise ValueError("duplicate request or further arrival after service")
            published[request] = tick
            markers["last"] = order
        elif kind == "service":
            if request not in published or request in serviced:
                raise ValueError("missing or duplicate service identity")
            if not serviced:
                markers["drain"] = order
                activation = available.pop(tick, None)
                if (activation is None or activation.batch_size != len(published)
                        or activation.queue_high_water < len(published) or activation.notifications != 1):
                    raise ValueError("unmatched charged activation or coalesced hint")
                first = tick
            elif tick != first:
                raise ValueError("burst split across activations")
            serviced.add(request)
        elif kind in ("complete", "fail"):
            if request not in serviced or request in terminal or (kind == "fail" and not policy.failure):
                raise ValueError("missing service, repeated terminal or undeclared failure")
            terminal.add(request)
            longest = max(longest, tick - published[request])
            if longest > policy.deadline:
                raise ValueError(f"{ring.ring_id}: request {request} exceeded progress bound")
        else:
            raise ValueError(f"unknown progress event {kind}")
    if not published or terminal != published.keys():
        raise ValueError("missing publication or pending request at end of burst")
    if not withheld and ("credit" not in markers or markers["credit"] >= markers["drain"]):
        raise ValueError("missing credit in the replenishment control")
    if not {"arm", "recheck", "hint"} <= markers.keys() or not (
            markers["arm"] < markers["recheck"] < markers["drain"]
            and markers["last"] < markers["hint"] < markers["drain"]):
        raise ValueError("missing or misordered arm, final publication, recheck or coalesced hint")
    side = "before" if markers["last"] < markers["arm"] else (
        "between" if markers["last"] < markers["recheck"] else "after")
    return (len(published), side, withheld), longest, previous


def analyze(result: measurement.Analysis, policy_blob: bytes, burst_blob: bytes) -> dict[str, object]:
    """Require exact coverage for each ring in an independently bound burst experiment."""
    if result.findings:
        raise ValueError("activation limits exceeded before progress checks")
    plan = measurement._object(measurement._decode(policy_blob),
                               {"capture_sha256", "bursts_sha256", "rings"}, "progress plan")
    if (plan["capture_sha256"] != result.capture_sha256
            or plan["bursts_sha256"] != digest_bytes(burst_blob)):
        raise ValueError("progress plan does not bind the observations")
    evidence = measurement._object(measurement._decode(burst_blob),
                                   {"capture_sha256", "complete", "rings"}, "progress observations")
    if evidence["complete"] is not True or evidence["capture_sha256"] != result.capture_sha256:
        raise ValueError("incomplete or crossed progress observations")
    names = {ring.ring_id for ring in result.rings}
    policies = measurement._object(plan["rings"], names, "planned rings")
    actual = measurement._object(evidence["rings"], names, "observed rings")
    reports: dict[str, object] = {}
    for ring in result.rings:
        key = ring.ring_id
        item = measurement._object(policies[key], {"batch_size", "bound_ticks", "allow_failure"}, key)
        allow = item["allow_failure"]
        if type(allow) is not bool:
            raise ValueError("allow_failure must be boolean")
        policy = _Policy(measurement._number(item["batch_size"], "batch_size", positive=True),
                         measurement._number(item["bound_ticks"], "bound_ticks", positive=True), allow)
        if policy.batch > ring.max_batch_size:
            raise ValueError("policy exceeds declared batch size")
        sizes = {1, max(1, policy.batch - 1)}
        required = {(count, side, held) for count in sizes for side in ("before", "between", "after")
                    for held in (False, True)}
        available = {a.tick: a for a in ring.activations}
        longest = 0
        window = result.window
        for burst in measurement._array(actual[key], "bursts", nonempty=True):
            case, elapsed, end = _burst(burst, ring, policy, window, available)
            window = measurement.Window(end + 1, window.end_tick, window.tick_hz)
            if case not in required:
                raise ValueError(f"{key}: repeated or unplanned burst case")
            required.remove(case)
            longest = max(longest, elapsed)
        if required or available:
            raise ValueError(f"{key}: missing burst cases or uncovered nonempty activation")
        reports[key] = {"bound_ticks": policy.deadline, "longest_ticks": longest,
                        "batch_size": policy.batch, "requests": ring.request_count}
    return {"policy_sha256": digest_bytes(policy_blob), "bursts_sha256": digest_bytes(burst_blob),
            "rings": reports}
