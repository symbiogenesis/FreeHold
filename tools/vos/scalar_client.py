# SPDX-License-Identifier: Apache-2.0
"""The [recovery observer](../../components/supervisor/README.md#client-observation-across-target-recovery)
executes only while the copy compartment is stopped.
"""

from vos import lifecycle_target

UNIT = "components/supervisor/test/recovery_client.c"
STACK = 4096
TEXT = 8192
DATA = f"""
    .align 12
client_stack:
    .space {STACK}
client_state:
    .space 128
client_destination:
    .space 8
"""
_STORES = {0: "acquired", 4: "retirement-result", 8: "delayed-result", 12: "delivery-result",
           48: "old-session", 52: "old-generation", 56: "old-request",
           60: "fresh-session", 64: "fresh-generation", 68: "fresh-request",
           76: "stale-result", 80: "duplicate-result", 84: "repeat-retirement-result"}


def code(stream: str) -> str:
    return f"""
    .align 16
client_entry:
    j client_vos_client_visit
{lifecycle_target.namespace(stream, "client_")}
client_end:
"""


def bootstrap() -> list[str]:
    return ["    la c20, client_entry", f"    li x5, {TEXT}",
            "    csetbounds c20, c20, x5", "    li x5, 0x1cb",
            "    candperm c20, c20, x5", "    csealentry c20, c20",
            *lifecycle_target._address(21, "service_state"), "    sc c20, 80(c21)"]


def dispatch() -> list[str]:
    """Preserve the kernel link privately. No live copy register crosses the call."""
    cap, address = lifecycle_target._cap, lifecycle_target._address
    return [
        "scalar_client_dispatch:", *address(20, "service_state"),
        "    sc c1, 88(c20)", "    lc c1, 80(c20)",
        *cap(2, "client_stack", STACK, 0xfe), f"    li x5, {STACK}", "    cincoffset c2, c2, x5",
        *cap(10, "client_state", 128, 7), *cap(11, "client_destination", 8, 7),
        *cap(12, "service_state + 72", 8, 3), *cap(13, "lifecycle_owned_span + 16", 32, 3),
        "    lc c20, 96(c31)", "    fence rw, rw",
        "    lbu x15, 0(c20)", "    lbu x16, 1(c20)", "    lwu x17, 4(c20)",
        "    lwu x14, 8(c20)", "    fence rw, rw",
        "    cclear 0, 0x03f9", "    cclear 1, 0xfffc",
        "scalar_client_call:", "    cjalr c1, c1, 0",
        "scalar_client_return:", "    cclear 0, 0xfbff", "    cclear 1, 0xffff",
        *lifecycle_target._root(), "    lc c2, 8(c31)",
        *address(20, "client_stack"), f"    li x6, {STACK // 8}",
        "scalar_client_scrub:", "    sc cnull, 0(c20)", "    cincoffsetimm c20, c20, 8",
        "    addi x6, x6, -1", "    bnez x6, scalar_client_scrub",
        *address(20, "service_state"), "    lc c1, 88(c20)", "    sc cnull, 88(c20)",
        "    li x3, 28", "    beqz x10, lifecycle_fail", "    cjr c1", "scalar_client_dispatch_end:",
    ]


class Observation:
    """Correlate the client's private state with the service and both timer cuts."""

    def __init__(self, symbols: dict[str, int]) -> None:
        self.s = symbols
        self.entry = symbols["client_entry"]
        self.end = symbols["client_end"]
        self.resume = symbols["scalar_client_return"]
        self.state = symbols["client_state"]
        self.output = symbols["client_destination"]
        self.stack = symbols["client_stack"]
        self.events: list[tuple[int, str, int]] = []
        self.active = False
        self.clean = True
        self.scrubbed = STACK

    def transition(self, order: int, pc: int, previous: int, registers: dict[int, tuple[int, int]]) -> None:
        if pc == self.entry:
            tags = {1, 2, 10, 11, 12, 13}
            self.clean &= (not self.active and self.scrubbed == STACK
                           and previous == self.s["scalar_client_call"]
                           and all(tag == int(reg in tags) and (reg in tags or 14 <= reg <= 17 or not word)
                                   for reg, (tag, word) in registers.items()))
            self.active = True
            self.events.append((order, "entry", registers[14][1]))
        else:
            self.clean &= (self.active and self.entry <= previous < self.end and not registers[10][0])
            self.active = False
            self.scrubbed = 0
            self.events.append((order, "return", registers[10][1]))

    def write(self, order: int, pc: int, fields: tuple[int, ...]) -> None:
        address, width, tag, value = fields
        client = self.entry <= pc < self.end
        if address < self.stack + STACK and address + width > self.stack:
            if not client:
                self.clean &= (pc == self.s["scalar_client_scrub"] and self.scrubbed < STACK
                               and fields == (self.stack + self.scrubbed, 8, 0, 0))
                self.scrubbed += 8
            else:
                self.clean &= self.active and self.stack <= address <= self.stack + STACK - width
            return
        if not client and (address >= self.output + 8 or address + width <= self.state):
            return
        self.clean &= self.active and client and not tag
        offset = address - self.state
        if address == self.output and width == 1:
            self.events.append((order, "delivered-byte", value))
        elif offset in _STORES and width == 4:
            self.events.append((order, _STORES[offset], value))
        elif offset == 72 and width == 1:
            self.events.append((order, "saved-byte", value))
        elif offset < 16 or offset + width > 48:
            self.clean = False

    def valid(self, recovery: list[tuple[int, str, int]], visits: list[tuple[int, str, int]],
              retirement: int) -> bool:
        if self.active or not self.clean or self.scrubbed != STACK:
            return False
        if [(name, value) for _, name, value in self.events] != [
                ("entry", 1), ("old-session", 11), ("old-generation", 1), ("old-request", 7),
                ("saved-byte", 123), ("acquired", 1), ("return", 1),
                ("entry", 2), ("retirement-result", 2), ("repeat-retirement-result", 0), ("return", 2),
                ("entry", 2), ("fresh-session", 11), ("fresh-generation", 2), ("fresh-request", 7),
                ("stale-result", 0), ("delayed-result", 0), ("return", 3),
                ("entry", 2), ("delivered-byte", 124), ("delivery-result", 1),
                ("duplicate-result", 0), ("return", 4)]:
            return False
        faults = [order for order, name, _ in recovery if name == "fault"]
        orders = [order for order, _, _ in self.events]
        starts = [order for order, name, _ in self.events if name == "entry"]
        ends = [order for order, name, _ in self.events if name == "return"]
        return (orders == sorted(set(orders)) and len(faults) == 2 and len(visits) == 18
                and faults[0] < starts[0] < ends[0] < retirement
                < visits[7][0] < starts[1] < ends[1] < visits[8][0]
                < visits[16][0] < starts[2] < ends[2] < visits[17][0]
                < faults[1] < starts[3])
