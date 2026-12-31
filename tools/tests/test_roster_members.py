# SPDX-License-Identifier: Apache-2.0
"""Controls on the [two installed boot paths](../vos/roster_bootstrap.py#inspect)."""

from copy import deepcopy
from dataclasses import replace
from functools import partial
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import (
    asm,
    boot_handoff,
    copy_service,
    dialect,
    encoding_sites,
    kernel_restore,
    kernel_target,
    lifecycle_target,
    roster_bootstrap,
    roster_cleanup,
    roster_copy,
    roster_inventory,
    roster_kernel,
    roster_rebuild,
    roster_roots,
    roster_slots,
    roster_storage,
    roster_target,
    scalar_wiring,
    supervisor_manifest,
)
from vos import (
    authenticated_kernel_boot as boot,
)


def _change(code: bytes, pc: int, name: str, args: list[int], base: int = boot.ENTRY) -> bytes:
    offset = pc - base
    changed = dialect.encode(name, args, pc).to_bytes(4, "little")
    ensure(code[offset:offset + 4] != changed, "selected an unchanged instruction")
    return code[:offset] + changed + code[offset + 4:]


def _bootstrap() -> None:
    root = TOOLS.parent
    capture = roster_rebuild._replay(root, {})
    result = capture.bootstrap(root)
    trace = result["paths"]["trace"]
    target = result["paths"]["verification"]
    ensure(result["kernel_entry"] == capture.layout.entry and trace["jump"] != target["jump"],
           "conflated the two wrapper paths")
    observation = capture.report["observations"]["comparison"]
    code = bytes.fromhex(trace["text_hex"])
    compare = partial(roster_bootstrap._comparison, layout=capture.layout, observation=observation)
    words = encoding_sites.inspect_text(code, boot.ENTRY, {})
    stop = next(pc for pc, (op, args) in words.items() if op == "bne" and args[0] == 9)
    _refuse(partial(compare, _change(code, stop, "bne", [9, 10, trace["jump"]])), "bypasses")
    _refuse(partial(compare, _change(code, trace["jump"], "cjalr", [1, 7, 0])), "cjalr")
    _refuse(partial(compare, _change(code, trace["jump"] - 4, "cmove", [30, 0])), "cmove")
    for key in observation:
        corrupt = observation | {key: observation[key] - 1}
        _refuse(partial(compare, code, observation=corrupt), "coverage")
    prefix = bytes.fromhex(target["text_hex"])[:target["comparison"] - boot.ENTRY]
    header = bytes.fromhex(capture.report["installation"]["authentication"]["message"])
    arguments = partial(roster_bootstrap._arguments, signature=target["signature_check"],
                        digest=target["digest"], jump=target["jump"], loads=target["loads"], header=header)
    for grant in target["grants"].values():
        _refuse(partial(arguments, _change(prefix, grant["pc"], "cmove", [4, 1])), "candperm")
        if grant["object_bytes"] != grant["bytes"]:
            loads = deepcopy(target["loads"])
            loads["other"] = {"address": grant["base"] + grant["object_bytes"], "bytes": 1}
            _refuse(partial(arguments, prefix, loads=loads), "another load")
    for pc, (op, args) in encoding_sites.inspect_text(prefix, boot.ENTRY, {}).items():
        if op in ("cjal", "bne"):
            mutation = _change(prefix, pc, op, [*args[:-1], args[-1] + 4])
            _refuse(partial(arguments, mutation), op)
    for field, base, reason in (("target", boot.ENTRY, "staged code"), ("traced", boot.SNAPSHOT, "snapshot"),
                                ("target", boot.SIGNATURE, "signature"), ("traced", capture.layout.entry, "kernel")):
        changed = replace(capture, **{field: boot._flip_load(getattr(capture, field), base)})
        _refuse(partial(changed.bootstrap, root), reason)


def _kernel() -> None:
    start = lifecycle_target.TEXT_BASE
    source = """
    .text
    _start:
    call next
    cjalr cnull, c1, 0
    next:
    addi x10, x0, 1
    cjalr cnull, c1, 0
    """
    program = asm.Assembler(source, text_base=start)
    (text, _), _, _ = program.assemble()
    code = bytes(text.data)
    functions = {"_start": start, "next": start + 8}
    counts = dict.fromkeys(functions, 2)
    inspect = partial(roster_kernel._body, start=start, functions=functions, counts=counts)
    ensure(inspect(code)["returns"] == [start + 4, start + 12], "bad return sites")
    _refuse(partial(inspect, code, functions=dict.fromkeys(functions, start)), "aliased")
    _refuse(partial(inspect, code, counts=counts | {"next": 3}), "step account")
    for offset, op, args, reason in (
        (0, "cjal", [1, start + 12], "bypasses"),
        (4, "cjalr", [0, 2, 0], "unsupported indirect"),
        (4, "addi", [0, 0, 0], "escapes"),
        (8, "beq", [5, 0, start], "escapes"),
        (12, "mret", [], "unexpected mret"),
    ):
        _refuse(partial(inspect, _change(code, start + offset, op, args, start)), reason)


def _inventory() -> None:
    root = TOOLS.parent
    inputs = {}
    replay = roster_rebuild._replay(root, inputs)
    report, layout = replay.report, replay.layout
    kernel = layout.sections[0]
    windows = boot_handoff.timer_windows(root)
    bitmap = kernel_target.revocation_window(root, lifecycle_target.DATA_BASE)
    account = report["timer_account"]
    successor = roster_target._STORAGE_BASE
    source = roster_target._adapter("", "", windows, bitmap, account["padded_boundary_steps"], successor, layout.tohost)
    externals = {item.args[0]: kernel.addr for item in asm.Assembler(source).items if item.text == "call"}
    externals[supervisor_manifest.SYMBOL] = layout.manifest.addr
    program = asm.Assembler(source, text_base=kernel.addr, data_base=lifecycle_target.DATA_BASE, externals=externals)
    (code, data), _, _ = program.assemble(record_sites=True)
    inspect = partial(scalar_wiring.roster_sites, root, storage_entry=successor,
                      boundary=account["padded_boundary_steps"], tohost=layout.tohost)
    grants = inspect(program, bytes(code.data), bytes(data.data))
    for original, altered, reason in (
        ("sc c20, 96(c31)", "sc c20, 88(c31)", "expected ('sc', (20, 96, 31))"),
        ("sc cnull, 96(c31)\n    lc c1", "sc c20, 96(c31)\n    lc c1", "expected ('sc', (0, 96, 31))"),
        ("sc c20, 88(c19)", "sc c20, 88(c19)\n    sc c20, 112(c19)", "c14 installed acknowledgment"),
        ("sc c20, 256(c19)", "sc c18, 256(c19)", "retained bootstrap root"),
    ):
        ensure(source.count(original) == 1, "ambiguous roster adapter mutation")
        changed_source = source.replace(original, altered)
        rebuilt = asm.Assembler(changed_source, text_base=kernel.addr, data_base=lifecycle_target.DATA_BASE,
                                externals=externals)
        (changed_code, changed_data), _, _ = rebuilt.assemble(record_sites=True)
        ensure(changed_code.data != code.data, "roster mutation left assembled bytes unchanged")
        _refuse(partial(inspect, rebuilt, bytes(changed_code.data), bytes(changed_data.data)), reason)
    # Resolve the labels of the lowered functions only for checking changes to the captured adapter.
    # The qualified rebuild obtains them independently from the compiler.
    first = program.symbols["lifecycle_halt"] + 4
    sites = encoding_sites.inspect_text(kernel.data[:first - kernel.addr], kernel.addr, {})
    calls = {pc: args[1] for pc, (op, args) in sites.items() if op == "cjal" and args[0] == 1}
    functions = dict(zip(roster_kernel._CALLS, calls.values(), strict=True))
    program.externals.update({"k_" + name: entry for name, entry in functions.items()})
    ensure(inspect(program, kernel.data, layout.sections[2].data) == grants,
           "installed authority differs from the adapter with stub calls")
    # Redirect each installed direct jump and branch to another in-range word.
    # A range check alone would accept the changed flow between grant sequences.
    for pc, (op, operands) in sites.items():
        if op not in ("beq", "bne", "blt", "bltu", "bge", "bgeu", "cjal") or pc in calls:
            continue
        target = operands[-1]
        alternate = target + 4 if target + 4 < first else target - 4
        changed_code = _change(kernel.data, pc, op, [*operands[:-1], alternate], kernel.addr)
        _refuse(partial(inspect, program, changed_code, layout.sections[2].data), "expected")
    adapter = partial(roster_kernel._adapter, first=first, functions=functions, symbols=program.symbols)
    adapter(kernel)
    for pc, target in calls.items():
        changed = replace(kernel, data=_change(kernel.data, pc, "cjal", [1, target + 4], kernel.addr))
        _refuse(partial(adapter, changed), "kernel adapter call")
    lifecycle = roster_target.Lifecycle(layout.sections[:4], program.symbols, windows, bitmap,
                                        account, layout.manifest.data, grants, "", "")
    entries = {name.removeprefix("copy-service."): pc for name, (section, pc) in layout.symbols.items()
               if section == ".text.copy-service"}
    wiring = roster_copy.inspect(layout.sections, entries, layout.tohost, copy_service.configuration(root),
                                 report["observations"]["copy"])
    resident = roster_storage.inspect(root, inputs, report, layout, replay.storage_grants)
    export = partial(roster_inventory.export, root, layout, report=report, lifecycle=lifecycle,
                     resident=resident, copy={"wiring": wiring})
    inventory = export()
    ensure(len(inventory["regions"]) == len(layout.sections) and not inventory["complete_authority"],
           "incomplete load coverage or overstated authority")
    ensure(len(inventory["grants"]) == len(grants) + len(wiring["grants"]) + len(replay.storage_grants),
           "omitted installed grants")
    _slot_controls(replay, lifecycle, inventory)
    _context_controls(replay, lifecycle, inventory)
    _root_controls(replay, lifecycle, inventory)
    groups = {"payload": list(inventory["regions"])}
    _refuse(partial(roster_inventory._regions, layout, groups | {"another": [kernel.name]}), "assigned twice")
    _refuse(partial(roster_inventory._regions, layout, {"payload": groups["payload"][1:]}), "unassigned load")
    for index, site in enumerate(grants):
        changed_grants = deepcopy(grants)
        changed_grants[index]["base"] = 0
        bad = replace(lifecycle, grants=changed_grants)
        reason = "device grant" if site["slot"] in ("private+16", "private+24", "private+32") else "outside"
        _refuse(partial(export, lifecycle=bad), reason)
    for actor in (resident, wiring):
        changed_record = deepcopy(actor)
        grant = next(g for g in changed_record["grants"] if g["mask"] == 2)
        grant["mask"] |= 4
        if actor is resident:
            _refuse(partial(export, resident=changed_record), "permissions")
        else:
            _refuse(partial(export, copy={"wiring": changed_record}), "permissions")
    changed_record = deepcopy(report)
    changed_record["observations"]["events"].reverse()
    _refuse(partial(export, report=changed_record), "first entries")


def _slot_controls(replay: roster_rebuild.Replay, lifecycle: roster_target.Lifecycle,
                   inventory: dict[str, Any]) -> None:
    """Exercise the recipient check beneath the signed image identity check."""
    layout = replay.layout
    slots = inventory["installed_slots"]
    bindings = inventory["grants"]
    ensure(len({row["address"] for row in slots}) == len(slots), "duplicate physical slots")
    for domain in range(2):
        stack = inventory["regions"][f".storage.{domain}.4"]["address"]
        edges = {row["role"]: row["address"] for row in slots if row["holder"] == f"resident {domain}"}
        ensure(edges == {"edge_binding": stack, "edge_digest": stack + 8, "done": stack + 16},
               "resident sentries do not follow the selected stack")
    covered = set()
    resolve = partial(roster_slots.resolve, TOOLS.parent, lifecycle=lifecycle, bindings=bindings)
    _refuse(partial(resolve, layout, bindings=[*bindings, bindings[0]]), "duplicate bounded grant")
    _refuse(partial(resolve, layout, bindings=[*bindings, bindings[0] | {"role": "unused"}]),
            "incomplete recipient classification")
    for row in slots:
        address = row["slot_payload_offset"]
        initial = replay.payload[address:address + 8]
        ensure(initial == bytes(8), "slot offset misses cleared initializer")
        pc = row["store_pc"]
        if pc in covered:
            continue
        covered.add(pc)
        start = row["store_payload_offset"]
        operation, args = encoding_sites.inspect_text(replay.payload[start:start + 4], pc, {})[pc]
        ensure(operation == "sc" and args == (row["source_register"], row["displacement"], row["base_register"])
               and args[0] != 0, "grant store offset misses capability source")
        sections = list(layout.sections)
        index = next(i for i, s in enumerate(sections) if s.name == row["issuer"])
        section = sections[index]
        sections[index] = replace(section, data=_change(section.data, pc, "sc", [0, *args[1:]], section.addr))
        mutant = replace(layout, sections=tuple(sections))
        _refuse(partial(resolve, mutant), "wrong installed capability store")
        if row["role"] in ("edge_binding", "edge_0"):
            unsealed = _change(section.data, row["grant_pc"], "cmove", [7, 7], section.addr)
            sections[index] = replace(section, data=unsealed)
            _refuse(partial(resolve, replace(layout, sections=tuple(sections))), "missing installed sentry seal")
    symbols = lifecycle.symbols
    alias = replace(lifecycle, symbols=symbols | {"fresh_roots": symbols["old_roots"]})
    _refuse(partial(resolve, layout, lifecycle=alias), "aliased recipient slots")
    misaligned = replace(lifecycle, symbols=symbols | {"restore_context": symbols["restore_context"] + 1})
    _refuse(partial(resolve, layout, lifecycle=misaligned), "invalid slot initializer")
    for issuer, role, key, value in (
        (".text.kernel", "mepcc", "sealed", False),
        (".text.kernel", "c11", "base", symbols["request"]),
        (".text.kernel", "fresh root 0", "base", symbols["grant_slots"]),
        (".storage.switch", "0 service", "mask", 0xff),
        (".storage.switch", "1 service", "slot", 104),
        (".copy.switcher", "ring", "slot", "client+8"),
        (".copy.switcher", "destination", "bytes", 8),
        (".copy.switcher", "edge_0", "sealed", False),
    ):
        changed = deepcopy(bindings)
        grant = next(g for g in changed if g["issuer"] == issuer and g["role"] == role)
        ensure(grant[key] != value, "unchanged recipient control")
        grant[key] = value
        _refuse(partial(resolve, layout, bindings=changed), "recipient contract")


def _context_controls(replay: roster_rebuild.Replay, lifecycle: roster_target.Lifecycle,
                      inventory: dict[str, Any]) -> None:
    context = inventory["supervisor_context"]
    slots = inventory["installed_slots"]
    rows = context["slots"]
    ensure([slot["role"] for slot in rows] == [*(f"c{i}" for i in range(32)), "mepcc"],
           "incomplete register file")
    ensure({r["role"] for r in rows if r["source"] == "grant"} == {"c2", "c10", "c11", "c12", "mepcc"}
           and [r["role"] for r in rows if r["source"] == "integer policy"] == ["c13"],
           "unexpected supervisor context grants")
    layout = replay.layout
    kernel = layout.sections[0]
    symbols = lifecycle.symbols
    check = partial(roster_slots.context_cycle, slots=slots)
    for n, row in enumerate(rows):
        off = n * kernel_restore.SLOT_BYTES
        ensure(row["restore_address"] == symbols["restore_context"] + off
               and row["save_address"] == symbols["saved_clear"] + off, "aliased context slots")
        for field in ("save", "load") if n else ("save",):
            pc, offset = row[field + "_pc"], row[field + "_payload_offset"]
            op, args = encoding_sites.inspect_text(replay.payload[offset:offset + 4], pc, {})[pc]
            ensure(op == ("sc" if field == "save" else "lc"), "wrong context site")
            altered = _change(kernel.data, pc, op, [args[0], args[1] ^ 8, args[2]], kernel.addr)
            sections = (replace(kernel, data=altered), *layout.sections[1:])
            _refuse(partial(check, replace(layout, sections=sections),
                            replace(lifecycle, sections=sections[:4])), "wrong context")
    moved = deepcopy(slots)
    next(row for row in moved if row["role"] == "mepcc")["address"] -= 8
    _refuse(partial(check, layout, lifecycle, slots=moved), "does not supply restored mepcc")
    for region in ("saved_clear", "restore_context"):
        span = context["retirement"][region]
        ensure(span["address"] == symbols[region] and span["bytes"] == kernel_restore.CONTEXT_BYTES,
               "partial retirement")
    wrong = replace(lifecycle, symbols=symbols | {"restore_context": symbols["saved_clear"]})
    _refuse(partial(check, layout, wrong), "separate within kernel storage")


def _root_controls(replay: roster_rebuild.Replay, lifecycle: roster_target.Lifecycle,
                   inventory: dict[str, Any]) -> None:
    handoffs = inventory["privileged_handoffs"]
    layout = replay.layout
    grants = inventory["grants"]
    slots = inventory["installed_slots"]
    check = partial(roster_roots.inspect, symbols=lifecycle.symbols, grants=grants, bounded=slots)
    first = handoffs["kernel_to_storage"]
    second = handoffs["storage_to_copy"]
    ensure(all(first[role]["clear_pc"] == first[role]["load_pc"] + 4 for role in ("data", "sentry")),
           "unexpected kernel root disposition")
    ensure(second["data"]["clear_pc"] == second["sentry"]["clear_pc"] < second["dispatch"]
           and second["failure_retained_registers"] == {}
           and handoffs["reset_roots_eliminated"] is False, "wrong privileged disposition")
    refusal = replay.report["storage_refusal"]
    ensure(refusal["clear_pc"] == second["failure_clear"] and refusal["htif_exit"] == 91
           and refusal["refused"] < refusal["clear_order"] < refusal["published"]
           and refusal["signed"] is False, "missing storage refusal evidence")
    verify = partial(roster_cleanup.check_refusal, layout.sections, layout.tohost, handoffs)
    for field, value in (("htif_exit", 0), ("signed", True), ("clear_pc", second["dispatch"]),
                         ("expected", replay.report["expected"])):
        _refuse(partial(verify, refusal | {field: value}), "wrong storage refusal")
    _refuse(partial(verify, refusal | {"published": refusal["clear_order"]}), "storage refusal cleanup")
    for slot in ("storage_data", "storage_sentry"):
        altered = deepcopy(refusal)
        altered["slots"][slot]["address"] += 8
        _refuse(partial(verify, altered), "storage refusal cleanup")
    observed = inventory["observed_privileged_slots"]
    reconcile = partial(roster_cleanup.reconcile, handoffs, transfers=inventory["observed_transfers"])
    for name, row in observed.items():
        for field in ("address", "store_pc", "load_pc", "clear_pc", "clear"):
            changed = row | {field: row["load"] if field == "clear" else row[field] + 4}
            _refuse(partial(reconcile, observed | {name: changed}), "observation differs")

    def damage(name: str, pc: int, operation: str, args: list[int], reason: str = "expected") -> None:
        sections = list(layout.sections)
        index = next(i for i, section in enumerate(sections) if section.name == name)
        section = sections[index]
        sections[index] = replace(section, data=_change(section.data, pc, operation, args, section.addr))
        _refuse(partial(check, replace(layout, sections=tuple(sections))), reason)

    for transfer in (first, second):
        for role in ("data", "sentry"):
            holder = transfer[role]
            _refuse(partial(check, layout, bounded=[*slots, {"address": holder["address"]}]), "aliased privileged")
            for action, expected in (("store", "sc"), ("load", "lc")):
                pc = holder[action + "_pc"]
                index = holder[action + "_payload_offset"]
                op, args = encoding_sites.inspect_text(replay.payload[index:index + 4], pc, {})[pc]
                ensure(op == expected, "privileged slot witness misses the installed instruction")
                damage(holder["issuer"], pc, op, [args[0], args[1] ^ 8, args[2]])
            damage(holder["issuer"], holder["clear_pc"], "sc", [1, 0, 31])
        damage(transfer["sentry"]["issuer"], transfer["sentry"]["store_pc"] - 4, "cmove", [7, 7])
    damage(".storage.switch", second["readiness_clear"], "cclear", [0, 0xe3e9])
    damage(".storage.switch", second["dispatch"] - 8, "bne", [10, 0, second["dispatch"]])
    for keep in (1, 6):
        damage(".storage.switch", second["failure_clear"], "cclear", [0, 0xfb7f ^ (1 << keep)])
    damage(".storage.switch", second["dispatch"] - 8, "bne", [10, 0, second["failure_clear"] + 4])
    damage(".storage.switch", second["failure_halt"], "cjal", [0, second["dispatch"]])
    damage(".copy.switcher", handoffs["before_copy_client_clear"], "cclear", [0, 0xff6b])
    area = next(s for s in slots if s["holder"] == "copy client" and s["role"] == "ring")
    for register in (1, 4, 6):
        damage(".copy.switcher", area["store_pc"], "sc", [register, 0, 2], "privileged register stored")
    hijacked = deepcopy(grants)
    next(g for g in hijacked if g["role"] == "c31")["base"] += 8
    _refuse(partial(check, layout, grants=hijacked), "invalid privileged frame")
    for issuer, role in ((".text.kernel", "c31"), (".storage.switch", "private"), (".copy.switcher", "client")):
        changed = deepcopy(grants)
        item = next(g for g in changed if (g["issuer"], g["role"]) == (issuer, role))
        site = item["pc"]
        for invalid in (float(site), site + 1, 0, None):
            item["pc"] = invalid
            _refuse(partial(check, layout, grants=changed), "invalid grant instruction")


def cases() -> list[Case]:
    return [Case("both M-mode wrapper loads, comparison coverage and no-link dispatch", _bootstrap),
            Case("kernel function boundaries, charged sizes and indirect returns", _kernel),
            Case("installed grants, kernel calls and physical membership", _inventory)]
