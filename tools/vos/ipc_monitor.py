# SPDX-License-Identifier: Apache-2.0
"""Check [scheduled requests](../../docs/assurance/proof-reuse/systems.md#checking-each-scheduled-request)
on the timed copy workload. The caller's trial limit covers the last read.
"""

from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from vos import copy_measurement, ring, ring_measurement
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


@dataclass(frozen=True)
class Diagnosis:
    illegal_edge: str | None
    visit: str
    response: str
    tail_ticks: int | None
    client_ticks: int | None


def check(publication: int, events: Sequence[tuple[str, int]], *, dispatch: tuple[int, int] | None,
          through: int | None, divisor: int | None, budget: int) -> Diagnosis:
    """Check one observed prefix. A known endpoint certifies contiguous coverage through that order.

    Missing dispatch means the observer saw no assigned visit in the covered interval.
    A gap in that observer's evidence must instead leave the endpoint unknown.
    A covered dispatch may still be running at the end of the prefix.
    """
    expected = ("take", "reclaimed", "tail", "client")
    if (type(publication) is not int or publication <= 0 or type(budget) is not int or budget <= 0
            or (divisor is not None and (type(divisor) is not int or divisor <= 0))):
        raise ValueError("invalid request clock or trial limit")
    if through is not None and (type(through) is not int or through < publication):
        raise ValueError("invalid capture endpoint")
    if dispatch is not None and (len(dispatch) != 2 or any(type(x) is not int for x in dispatch)
                                 or not publication < dispatch[0] < dispatch[1]
                                 or (through is not None and dispatch[0] > through)):
        raise ValueError("invalid visit interval")
    if any(type(order) is not int or order <= 0 or (through is not None and order > through)
           for _, order in events):
        raise ValueError("invalid event order or event past capture")
    edge = None
    previous = publication
    orders: dict[str, int] = {}
    for index, (name, order) in enumerate(events):
        if index >= len(expected) or name != expected[index] or order <= previous:
            edge = f"{name} at {order}"
            break
        if dispatch is not None and not dispatch[0] < order < dispatch[1]:
            edge = f"{name} outside visit at {order}"
            break
        orders[name] = previous = order

    def elapsed(order: int | None) -> int | None:
        return None if divisor is None or order is None else order // divisor - publication // divisor

    tail, client, coverage = elapsed(orders.get("tail")), elapsed(orders.get("client")), elapsed(through)
    # The endpoint is inclusive. A silent prefix at the deadline may still
    # contain a response later in that same tick.
    expired = coverage is not None and coverage > budget
    visit = "observed" if dispatch is not None else ("missed" if expired else "incomplete")
    response = "incomplete"
    if edge is None and through is not None and divisor is not None:
        if client is not None:
            response = "within_trial" if client <= budget else "late"
        elif expired and dispatch is not None:
            if dispatch[0] // divisor - publication // divisor > budget:
                response = "late_visit"
            else:
                response = "stalled_service" if tail is None else "missing_client_read"
    return Diagnosis(edge, visit, response, tail, client)


def _placement(world: ring.World, item: dict[str, Any], budget: int, *, wrap: bool) -> dict[str, Any]:
    plan = copy_measurement.schedule(world, wrap=wrap)
    queue, = item["ring"]["rings"]
    windows = item["work"]["visits"]
    accounting = item["work"]["accounting"]
    divisor = item["response"]["instructions_per_tick"]
    stop = accounting["end_order_exclusive"]
    if type(divisor) is not int or divisor <= 0 or type(stop) is not int or stop <= 1:
        raise ValueError("invalid copy clock or capture endpoint")
    through = stop - 1
    if not len(plan) == len(windows) == len(queue["activations"]):
        raise ValueError("copy visit count differs from the scheduled workload")
    rows = []
    previous = 0
    for i, (planned, actual, charged) in enumerate(zip(plan, windows, queue["activations"], strict=True)):
        begin, end = actual["begin_order"], actual["end_order"]
        if (type(begin) is not int or type(end) is not int or not previous < begin < end <= through
                or end // divisor != item["origin_tick"] + charged["tick"]
                or not planned.count == actual["requests"] == charged["batch_size"] == len(charged["requests"])
                or planned.offered - planned.offset != charged["queue_high_water"]
                or actual["caller_instructions"] + actual["service_instructions"] != end - begin):
            raise ValueError(f"copy visit {i} differs from the scheduled workload")
        previous = end
    assignments = ((i, j, visit.offset + j + 1) for i, visit in enumerate(plan) for j in range(visit.count))
    last_publication = 0
    for (i, j, request_id), delivery, slot, work in zip(assignments, item["response"]["deliveries"],
                                                        item["slots"]["deliveries"], accounting["requests"], strict=True):
        publication = delivery["publication_order"]
        charge = queue["activations"][i]["requests"][j]
        if (delivery["request"] != request_id or delivery["generation"] != world["ring"]["session_generation"]
                or work["visit"] != i or work["declaration_units"] != charge["cost"] or publication <= last_publication
                or not slot["publication_order"] == work["publication_order"] == publication
                or delivery["tail_order"] != slot["tail_order"]):
            raise ValueError(f"wrong publication or assigned visit at {publication}")
        last_publication = publication
        window = windows[i]
        events = (("take", delivery["service_order"]), ("reclaimed", slot["reclaimed_order"]),
                  ("tail", slot["tail_order"]), ("client", delivery["client_order"]))
        result = check(publication, events, dispatch=(window["begin_order"], window["end_order"]),
                       through=through, divisor=divisor, budget=budget)
        if result.illegal_edge is None and (result.tail_ticks != delivery["tail_ticks"]
                or result.client_ticks != delivery["client_ticks"] or result.client_ticks != sum(work["ticks"].values())):
            raise ValueError(f"request clocks disagree at {publication}")
        rows.append({"generation": delivery["generation"], "request_id": request_id, "publication": publication,
                     "operation": charge["operation"], "assigned_visit": i, **asdict(result)})
    if not rows or len(rows) != queue["request_count"]:
        raise ValueError("missing copy requests")
    return {"image_sha256": item["elf_sha256"], "trace_sha256": item["trace_sha256"],
            "raw_trace_sha256": item["raw_trace_sha256"],
            "through_order": through, "instructions_per_tick": divisor,
            "identity": item["ring"]["identity"], "ring": queue["ring_id"], "session": None,
            "visits": len(plan), "idle_visits": sum(not visit.count for visit in plan),
            "within_trial_limits": item["within_trial_limits"], "requests": rows}


def analyze(root: Path, report: dict[str, Any]) -> dict[str, Any]:
    """Use only the host runner's checked pair, including both of its trial verdicts."""
    declaration = (root / ring.DECLARATION).read_bytes()
    world, = (w for w in ring_measurement._read_declaration(root, declaration)["worlds"]
              if w["world"] == "ring_reference")
    digest = digest_bytes(declaration)
    budget = report["trial"]["response_budget_ticks"]
    if type(budget) is not int or budget <= 0:
        raise ValueError("monitor requires a positive response budget")
    placements = {}
    for name in ("lower", "upper"):
        item = report["placements"][name]
        if item["ring"]["declaration_sha256"] != digest:
            raise ValueError("monitor declaration differs from captured interface")
        placements[name] = _placement(world, item, budget, wrap=name == "upper")
    clean = all(row["illegal_edge"] is None and row["visit"] == "observed" and row["response"] == "within_trial"
                for place in placements.values() for row in place["requests"])
    return {"schema": "ipc-monitor-v1", "scope": report["scope"], "trial": report["trial"],
            "manifest_sha256": report["manifest_sha256"], "declaration_sha256": digest,
            "archive_revision": report["archive_revision"], "profile_sha256": report["profile_sha256"],
            "sources_sha256": report["sources_sha256"],
            "milestone_acceptance": "open", "production_admission": False, "full_roster": False,
            "within_trial_limits": report["within_trial_limits"], "placements": placements,
            "passed": clean and report["within_trial_limits"]
                      and all(place["within_trial_limits"] for place in placements.values())}
