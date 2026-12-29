# SPDX-License-Identifier: Apache-2.0
"""The bounded model-checking smoke's plan, held against the dialect it is scoped by.

Nothing here runs a formal tool, and nothing could: riscv-formal and SymbiYosys are
not pinned. What these cases decide is the plan's own consistency, which is the part
that can drift before the gate ever runs: the instruction scope is read out of the
generated dialect table, every constructor of the classified files is classified, a
constructor the model gains or loses is reported rather than silently dropped, and a
model owed in riscv-formal's place is owed for a form the scope covers.
"""

from dataclasses import replace

from tests.harness import Case, ensure
from vos import bmc, bmc_vectors, dialect


def _scope_is_the_integer_computational_forms() -> None:
    covered = set(bmc.scope())
    for name in ("add", "addi", "addiw", "addw", "lui", "slli", "sraiw", "mul", "mulw",
                 "div", "remuw", "andn", "sh1add.uw", "rori", "bexti", "clmul", "pack",
                 "brev8", "xperm8", "czero.eqz"):
        ensure(name in covered, f"`{name}` is an integer computational form and in scope")
    for name in ("lw", "sd", "beq", "auipcc", "cjal", "cjalr", "csrrw", "ecall", "mret",
                 "fence", "lc", "sc", "cmove", "amoadd.w"):
        ensure(name not in covered,
               f"`{name}` is a form riscv-formal's model cannot judge here and is excluded")
    ensure("clmulr" not in covered,
           "`clmulr` is `Zbc` alone, which the dialect does not decode (R-15-048a)")


def _classification_is_closed() -> None:
    wrong = bmc.findings()
    ensure(not wrong, f"every constructor of the classified files is classified, got {wrong}")


def _owed_models_are_for_forms_in_scope() -> None:
    covered, owed = set(bmc.scope()), set(bmc.MODELS_OWED)
    ensure(owed <= covered, f"a model is owed only for a form in scope, got "
                            f"{sorted(owed - covered)}")
    for name in ("div", "divw", "rem", "remw"):
        ensure(name in owed, f"riscv-formal's `{name}` divides unsigned outside its "
                             "alternative-operations mode, so a model is owed for it")
    ensure("remuw" in owed, "a model is owed for remuw's word-width divisor zero test")
    for name in ("xperm4", "xperm8"):
        ensure(name in owed, f"riscv-formal's `{name}` model does not scale the index")
    for name in ("divu", "divuw", "remu"):
        ensure(name in covered - owed, f"`{name}` retains its upstream reference model")
    for name in ("czero.eqz", "czero.nez"):
        ensure(name in owed, f"riscv-formal carries no `{name}` model, so one is owed")
    lost = {name: row for name, row in dialect.TABLE.items() if row.ctor != "ZICOND_RTYPE"}
    ensure(any("czero.eqz" in f for f in bmc.findings(lost)),
           "a model owed for a form the scope no longer covers is reported")


def _a_new_constructor_is_a_finding() -> None:
    add = dialect.TABLE["add"]
    gained = {**dialect.TABLE, "frob": replace(add, ctor="FROB")}
    ensure(any("FROB" in f for f in bmc.findings(gained)),
           "a base constructor nobody classified is reported")
    lost = {name: row for name, row in dialect.TABLE.items() if row.ctor != "MULW"}
    ensure(any("MULW" in f for f in bmc.findings(lost)),
           "a scope constructor no row carries is reported as a rule selecting nothing")
    ensure("mulw" not in bmc.scope(lost), "and the scope follows the table")


def _depths_admit_a_cover() -> None:
    depths = {check.name: check.depth for check in bmc.CHECKS}
    ensure("cover" in depths and depths["cover"] >= depths["insn"],
           "the cover check reaches at least the instruction depth, which is what makes "
           "an instruction verdict non-vacuous")
    ensure(len(depths) == len(bmc.CHECKS), "each check kind is declared once")


def _only_liveness_assumes_fairness() -> None:
    assumes = {check.name: check.assumes for check in bmc.CHECKS}
    ensure("fairness" in assumes.get("liveness", ""),
           "liveness states the fairness assumption it needs, since an unconstrained "
           "memory that never answers keeps any instruction from retiring")
    others = sorted(name for name, what in assumes.items() if what and name != "liveness")
    ensure(not others,
           f"the safety checks hold under unconstrained responses and assume nothing, "
           f"got assumptions on {others}")


def _replacement_vectors() -> None:
    pairs = list(bmc_vectors.operands())
    ensure(pairs.count((0, 0)) == 1 and (1 << 31, 1 << 32) in pairs and
           (1 << 63, (1 << 64) - 1) in pairs, "register sweep, word zero and signed overflow")
    for lane in range(8):
        ensure({right >> (8 * lane) & 255 for _, right in pairs} == set(range(256)),
               "each byte position sees every selector")
    program = bmc_vectors.program(pairs)
    sections, _, _ = program.assemble(record_sites=True)
    text, data = sections
    ensure(text.addr + len(text.data) <= data.addr, "model vectors fit before HTIF data")
    names = bmc_vectors.instructions()
    sites = [site for site in program.sites if site.opcode in names]
    ensure([site.opcode for site in sites] == names * len(pairs), "whole product of forms and inputs")


def _replacement_observations() -> None:
    pairs = [(1, 2)]
    program = bmc_vectors.program(pairs)
    program.assemble(record_sites=True)
    sites = [site for site in program.sites if site.opcode in bmc.MODELS_OWED]
    records = ["I 0000000080000000 00100293", "X 5 0 0000000000000001",
               "I 0000000080000004 00200E93", "X 29 0 0000000000000002"]
    # A synthetic result tests transport alone. The simulator supplies real values.
    for site in sites:
        records.extend((f"I {site.address:016X} {site.word:08X}", "X 12 0 AABBCCDDEEFF0011"))
    rows = bmc_vectors.vectors(sites, records, pairs)
    ensure(rows == [f"{s.word:08X} 0000000000000001 0000000000000002 AABBCCDDEEFF0011\n"
                    for s in sites], "observed write reaches the corresponding model")
    for bad, reason in (
        (records[2:], "operand"),
        ([*records[:1], records[1].replace("5 0", "5 1"), *records[2:]], "operand"),
        ([*records[:-1], records[-1].replace("12 0", "12 1")], "effect"),
        ([*records[:-1], records[-1].replace("12 0", "13 0")], "effect"),
        (records + records[-1:], "effect"),
        ([*records, "T 0 0000000000000002"], "trap"),
        (records[:-2], "missing"),
        (records + records[-2:], "extra"),
        ([*records[:-2], records[-2][:-8] + "00000013", records[-1]], "retirement"),
        (records[:4] + records[6:8] + records[4:6] + records[8:], "retirement"),
    ):
        try:
            bmc_vectors.vectors(sites, bad, pairs)
        except ValueError as exc:
            ensure(reason in str(exc), str(exc))
        else:
            raise AssertionError(f"missed {reason} defect")


def cases() -> list[Case]:
    return [
        Case("scope-is-the-integer-computational-forms",
             _scope_is_the_integer_computational_forms),
        Case("classification-is-closed", _classification_is_closed),
        Case("owed-models-are-for-forms-in-scope", _owed_models_are_for_forms_in_scope),
        Case("a-new-constructor-is-a-finding", _a_new_constructor_is_a_finding),
        Case("depths-admit-a-cover", _depths_admit_a_cover),
        Case("only-liveness-assumes-fairness", _only_liveness_assumes_fairness),
        Case("replacement vectors cover the dialect and operand boundaries", _replacement_vectors),
        Case("replacement observations reject missing or changed execution", _replacement_observations),
    ]
