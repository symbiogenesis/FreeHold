# SPDX-License-Identifier: Apache-2.0
"""The elaboration seam: an authored source standing for an imported one, and the
diff that tells an authored replacement from a finding.

Two mechanisms, and both are held here because neither can be held by a run. The
elaboration reads two gitlinks, one of which no checkout of this repository has
initialized, so the file list is composed against a synthetic manifest and the diff
is decided over the two inventories as sets. That is the whole of what each decides:
composition is a text transform over a manifest, and the partition is set algebra over
two module-kind sets and two attribution maps.

A row also places what its authored source requires, the imported manifest naming no
authored package: once, immediately ahead of it, refused by name when absent.

The one row the table carries today, the format adapter, is held here as well: that
the declaration itself composes against the synthetic manifest and attributes nothing,
that the adapter is in the standalone-lintable set too, that the file on disk declares
the imported package's name and no member of the delta's deletion rows, and that its
cause table is the two Sail files' it restates. Those last two read the tree rather
than a sandbox, because what they hold is the file the row stands in the imported
build.

Six edges carry the weight. An authored source stands at the *first* imported line it
replaces and the rest are dropped, so one authored file for a tree of imported ones is
one entry where the tree was. A declared substitution that reaches no line of the
manifest is a refusal rather than a file list one source short, because the two are
indistinguishable in the result and opposite in meaning. An imported source the manifest
names and the checkout does not carry is the third refusal, its line gone from the build
and the kinds it declared unreadable. A line dropped as unreached is not then available
to be substituted, which is the first refusal's sharpest case. A module kind is
attributed by what the SystemVerilog *declares*, so a comment carrying a module
declaration is not one. And a declared name is reduced the way a netlist name is, so the
two name spaces join rather than reporting one module as two findings.
"""

import io
import json
import re
import subprocess
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from typing import BinaryIO, cast
from unittest.mock import patch

from tests.harness import Case, ensure, sandbox_tree
from vos import provenance, rtl_width, socmap
from vos.cli import rtl
from vos.corpus import find_root

# A manifest in the imported core's own shape: a comment, a repository variable, an
# include directory, a tree this configuration does not reach, the configuration package
# left to the caller, and the sources a substitution stands in for.
_MANIFEST = """\
// Manifest for the CORE RTL model.
${CVA6_REPO_DIR}/vendor/pulp-platform/fpga-support/rtl/SyncDpRam.sv

+incdir+${CVA6_REPO_DIR}/core/include/

// Floating point unit
${CVA6_REPO_DIR}/core/cvfpu/src/fpnew_pkg.sv

${CVA6_REPO_DIR}/core/include/config_pkg.sv
${CVA6_REPO_DIR}/core/include/${TARGET_CFG}_config_pkg.sv
${CVA6_REPO_DIR}/core/cache_subsystem/wt_dcache.sv
${CVA6_REPO_DIR}/core/cache_subsystem/wt_dcache_mem.sv
${CVA6_REPO_DIR}/core/store_unit.sv
${CVA6_REPO_DIR}/core/include/cva6_cheri_pkg.sv
"""

_FLIST = f"{rtl.CORE}/{rtl.CORE_FLIST}"
_DCACHE = "core/cache_subsystem/wt_dcache.sv"
_DCACHE_MEM = "core/cache_subsystem/wt_dcache_mem.sv"
_FORMAT = "core/include/cva6_cheri_pkg.sv"

_SRAM = rtl.Substitution(imported=(_DCACHE, _DCACHE_MEM), authored="rtl/vos_sram.sv")

_TREE = {
    _FLIST: _MANIFEST,
    f"{rtl.CORE}/{_DCACHE}": "module wt_dcache ();\nendmodule\n",
    f"{rtl.CORE}/{_DCACHE_MEM}": "module wt_dcache_mem ();\nendmodule\n",
    "rtl/vos_sram.sv": "// module wt_dcache is what this replaces\n"
                       "module vos_sram ();\nendmodule\n",
    provenance.CONFIG: "package vos_c_class_config_pkg;\nendpackage\n",
}


def _compose(root: Path, *subs: rtl.Substitution) -> rtl.FileList:
    return rtl._file_list(root, root / provenance.CONFIG, subs)


def _substitution_placed_once_at_the_first_line() -> None:
    with sandbox_tree(_TREE) as root:
        files = _compose(root, _SRAM)
    authored = str(root / "rtl/vos_sram.sv")
    ensure(files.lines.count(authored) == 1,
           f"one authored source is one entry, got {files.lines.count(authored)}")
    ensure(not any(_DCACHE in line or _DCACHE_MEM in line for line in files.lines),
           f"both replaced imported sources are gone, got {files.lines!r}")
    # The manifest's own order decides where the replacement sits: after the
    # configuration package it followed and before the source that followed it.
    where = files.lines.index(authored)
    ensure(files.lines[where - 1].endswith("vos_c_class_config_pkg.sv"),
           f"the authored source sits at the first line it replaced, got "
           f"{files.lines[where - 1]!r}")
    ensure(files.lines[where + 1].endswith("store_unit.sv"),
           f"and the rest of the manifest follows it, got {files.lines[where + 1]!r}")
    ensure(files.taken == (_SRAM,), f"the substitution read back as {files.taken!r}")
    ensure(not files.refusals, f"a matched substitution refuses nothing, got "
                               f"{files.refusals!r}")


def _configuration_and_unreached_still_apply() -> None:
    with sandbox_tree(_TREE) as root:
        files = _compose(root, _SRAM)
    ensure(str(root / provenance.CONFIG) in files.lines,
           "the configuration package is still substituted at its own line")
    ensure(not any("cvfpu" in line for line in files.lines),
           f"the trees this configuration does not reach are still dropped, got "
           f"{files.lines!r}")
    ensure(not any(rtl.CORE_VAR in line for line in files.lines),
           f"the repository variable is still expanded, got {files.lines!r}")


def _empty_table_composes_the_manifest_alone() -> None:
    with sandbox_tree(_TREE) as root:
        files = _compose(root)
        with_sub = _compose(root, _SRAM)
    ensure(files.taken == () and files.unmatched == () and files.missing == (),
           "an empty declaration decides nothing about any substitution")
    ensure(any(_DCACHE in line for line in files.lines),
           "and leaves every imported source in the list it composed")
    ensure(len(files.lines) == len(with_sub.lines) + 1,
           f"two imported entries become one authored entry, {len(files.lines)} "
           f"against {len(with_sub.lines)}")


def _assertion_macros_precede_both_arms() -> None:
    with sandbox_tree(_TREE) as root:
        for files in (_compose(root), _compose(root, _SRAM)):
            header = str(root / rtl.PRIM / rtl.PRIM_ASSERTIONS)
            ensure(files.lines[0] == header and files.lines.count(header) == 1,
                   "both arms need the upstream assertion definitions before any source")


def _unmatched_declaration_is_a_refusal() -> None:
    absent = rtl.Substitution(imported=("core/nowhere.sv",),
                              authored="rtl/vos_sram.sv")
    with sandbox_tree(_TREE) as root:
        files = _compose(root, absent)
    ensure(files.taken == (), "a substitution matching no line has not been taken")
    ensure(files.unmatched == (("rtl/vos_sram.sv", "core/nowhere.sv"),),
           f"the unmatched declaration read back as {files.unmatched!r}")
    ensure(len(files.refusals) == 1 and files.refusals[0].startswith("FAIL"),
           f"an unmatched declaration is one refusal, got {files.refusals!r}")


def _partly_matched_declaration_is_a_refusal() -> None:
    # The edge a per-substitution verdict has to have: one of two imported sources
    # matched leaves the other in the build beside the authored replacement.
    partial = rtl.Substitution(imported=(_DCACHE, "core/nowhere.sv"),
                               authored="rtl/vos_sram.sv")
    with sandbox_tree(_TREE) as root:
        files = _compose(root, partial)
    ensure(files.taken == (),
           "a substitution one of whose sources missed has not been taken")
    ensure(files.unmatched == (("rtl/vos_sram.sv", "core/nowhere.sv"),),
           f"the missed source alone is unmatched, got {files.unmatched!r}")


def _unreached_line_cannot_be_substituted() -> None:
    # A line dropped as unreached is not available to stand in for, and the two ways of
    # losing a line read alike in the result: the refusal is what tells them apart.
    dropped = rtl.Substitution(imported=("core/cvfpu/src/fpnew_pkg.sv",),
                               authored="rtl/vos_sram.sv")
    with sandbox_tree(_TREE) as root:
        files = _compose(root, dropped)
    ensure(files.taken == () and len(files.unmatched) == 1,
           f"substituting for an unreached line refuses, got {files.unmatched!r}")


def _missing_authored_source_is_a_refusal() -> None:
    gone = rtl.Substitution(imported=(_DCACHE,), authored="rtl/vos_nothing.sv")
    with sandbox_tree(_TREE) as root:
        files = _compose(root, gone)
    ensure(files.missing == ("rtl/vos_nothing.sv",),
           f"an authored source not in the checkout read back as {files.missing!r}")
    ensure(len(files.refusals) == 1,
           f"and is one refusal rather than a silent entry, got {files.refusals!r}")


def _imported_source_the_checkout_lacks_is_a_refusal() -> None:
    # The third way a declaration can mean nothing, and the quiet one: the line matched,
    # so it is out of the build, and the file is not on disk, so the kinds it declared
    # are unreadable and the substitution's displacements would read as the parameters'
    # removals, which is the one mis-attribution the partition exists to prevent.
    ghost = rtl.Substitution(imported=("core/store_unit.sv",),
                             authored="rtl/vos_sram.sv")
    with sandbox_tree(_TREE) as root:
        files = _compose(root, ghost)
    ensure(files.unmatched == (),
           f"the declaration did reach a line of the manifest, got {files.unmatched!r}")
    ensure(files.absent == (("rtl/vos_sram.sv", "core/store_unit.sv"),),
           f"the unreadable imported source read back as {files.absent!r}")
    ensure(files.taken == (),
           "and the row is not one the diff attributes by, its displacements being "
           "unreadable")
    ensure(len(files.refusals) == 1 and files.refusals[0].startswith("FAIL"),
           f"which is one refusal rather than a silent skip, got {files.refusals!r}")


def _package_row_is_taken_and_attributes_nothing() -> None:
    # R1b's own first row: a package standing for a package. It is taken, and both
    # attribution maps are empty, so the partition says nothing about it at all.
    row = rtl.Substitution(imported=(_FORMAT,), authored="rtl/vos_format_pkg.sv")
    tree = dict(_TREE)
    tree[f"{rtl.CORE}/{_FORMAT}"] = "package cva6_cheri_pkg;\nendpackage\n"
    tree["rtl/vos_format_pkg.sv"] = "package vos_cheri_pkg;\nendpackage\n"
    with sandbox_tree(tree) as root:
        files = _compose(root, row)
        introduced, displaced = rtl._substitution_modules(root, files.taken)
    ensure(files.taken == (row,) and not files.refusals,
           f"the row is taken and refuses nothing, got {files.taken!r}")
    ensure(introduced == {} and displaced == {},
           f"and attributes nothing on either side, got {introduced!r} {displaced!r}")


def _declared_row_is_taken_and_attributes_nothing() -> None:
    # The row `SUBSTITUTIONS` itself carries, composed against the synthetic manifest
    # rather than a private copy of it, so a change to the declaration is a change
    # here: it is taken at the imported package's own line, refuses nothing, and
    # attributes nothing on either side, both files declaring a package and no module.
    tree = dict(_TREE)
    tree[f"{rtl.CORE}/{rtl.IMPORTED_FORMAT_PACKAGE}"] = "package cva6_cheri_pkg;\nendpackage\n"
    tree[socmap.ARTIFACT] = "package vos_soc_map_pkg;\nendpackage\n"
    tree[rtl.FORMAT_PACKAGE] = "package vos_cheri_pkg;\nendpackage\n"
    tree[rtl.WIDTH_PACKAGE] = "package vos_scalar_width_pkg;\nendpackage\n"
    tree[rtl.ADAPTER_PACKAGE] = ("package cva6_cheri_pkg;\n  import vos_cheri_pkg::*;\n"
                                 "endpackage\n")
    with sandbox_tree(tree) as root:
        files = _compose(root, *rtl.SUBSTITUTIONS)
        introduced, displaced = rtl._substitution_modules(root, files.taken)
    ensure(len(rtl.SUBSTITUTIONS) == 1,
           f"one row is declared today, the first seam's, got {rtl.SUBSTITUTIONS!r}")
    ensure(files.taken == rtl.SUBSTITUTIONS and not files.refusals,
           f"the declared row is taken and refuses nothing, got {files.taken!r} "
           f"{files.refusals!r}")
    ensure(introduced == {} and displaced == {},
           f"and attributes nothing on either side, got {introduced!r} {displaced!r}")
    authored = str(root / rtl.ADAPTER_PACKAGE)
    ensure(files.lines.count(authored) == 1
           and not any(rtl.IMPORTED_FORMAT_PACKAGE in line for line in files.lines),
           f"the adapter stands where the imported package did, got {files.lines!r}")
    where = files.lines.index(authored)
    ensure(files.lines[where - 2:where] == (str(root / rtl.FORMAT_PACKAGE), str(root / rtl.WIDTH_PACKAGE)),
           "format and width packages are placed in dependency order")
    ensure(files.lines[where - 3] == str(root / socmap.ARTIFACT),
           "store classification needs the composed physical map before the width package")
    ensure(files.lines[where - 4].endswith("store_unit.sv"),
           f"at the imported package's own line of the manifest, got "
           f"{files.lines[where - 4]!r}")


def _required_source_is_placed_once_and_refused_when_absent() -> None:
    # The imported manifest names no authored package, so a row has to place what its
    # source imports: once, ahead of it, at the line it replaces, and two rows requiring
    # one package place it once. A required source not on disk is the same refusal an
    # absent authored source is, because the arm would compile without it either way.
    first = rtl.Substitution(imported=(_DCACHE,), authored="rtl/vos_sram.sv",
                             requires=("rtl/vos_fmt.sv",))
    second = rtl.Substitution(imported=(_FORMAT,), authored="rtl/vos_fmt_adapter.sv",
                              requires=("rtl/vos_fmt.sv",))
    tree = dict(_TREE)
    tree[f"{rtl.CORE}/{_FORMAT}"] = "package cva6_cheri_pkg;\nendpackage\n"
    tree["rtl/vos_fmt.sv"] = "package vos_fmt;\nendpackage\n"
    tree["rtl/vos_fmt_adapter.sv"] = "package cva6_cheri_pkg;\nendpackage\n"
    with sandbox_tree(tree) as root:
        files = _compose(root, first, second)
        alone = _compose(root, first)
    required = str(root / "rtl/vos_fmt.sv")
    ensure(files.taken == (first, second) and not files.refusals,
           f"both rows are taken, got {files.taken!r} {files.refusals!r}")
    ensure(files.lines.count(required) == 1,
           f"a source two rows require is placed once, got {files.lines.count(required)}")
    ensure(files.lines.index(required) + 1 == files.lines.index(str(root / "rtl/vos_sram.sv")),
           "immediately ahead of the first source that requires it")
    ensure(len(files.lines) == len(alone.lines),
           f"and the second row adds no entry for it, {len(files.lines)} against "
           f"{len(alone.lines)}")
    gone = rtl.Substitution(imported=(_DCACHE,), authored="rtl/vos_sram.sv",
                            requires=("rtl/vos_nowhere.sv",))
    with sandbox_tree(_TREE) as root:
        refused = _compose(root, gone)
    ensure(refused.missing == ("rtl/vos_nowhere.sv",) and len(refused.refusals) == 1,
           f"a required source not in the checkout is one refusal, got "
           f"{refused.missing!r} {refused.refusals!r}")


def _adapter_sits_in_both_declarations() -> None:
    # The lint gate reaches no substituted source in general, a source written to stand
    # in the imported datapath compiling against the imported packages; the adapter
    # imports the format package alone, so it is the one row that also lints alone.
    ensure(rtl.SUBSTITUTIONS[0].authored == rtl.ADAPTER_PACKAGE,
           f"the first row stands the adapter, got {rtl.SUBSTITUTIONS[0]!r}")
    ensure(rtl.ADAPTER_PACKAGE in rtl.AUTHORED,
           f"and the adapter is in the standalone-lintable set, got {rtl.AUTHORED!r}")
    ensure(rtl.AUTHORED.index(rtl.FORMAT_PACKAGE) < rtl.AUTHORED.index(rtl.ADAPTER_PACKAGE),
           "after the format package it imports")


# Every member the delta's §2.1 deletion rows name, plus the two the structure rows
# replace with a pair or a split: an adapter that grows one of these elaborates the
# datapath against the wrong format, which is the trap the delta's closing line names.
_DELETED: tuple[str, ...] = (
    "CAP_UPERMS_WIDTH", "CAP_UPERMS_SHIFT", "CAP_RSERV_HI_WIDTH", "CAP_RSERV_LO_WIDTH",
    "CAP_E_HALF_WIDTH", "CAP_GUEST_EXCEPTION", "CAP_INSTR_FETCH_FAULT",
    "CAP_DATA_ACCESS_FAULT", "CAP_JUMP_BRANCH_FAULT", "CAP_TAG_VIOLATION",
    "CAP_SEAL_VIOLATION", "CAP_PERM_VIOLATION", "CAP_INVALID_ADDRESS_VIOLATION",
    "CAP_BOUNDS_VIOLATION", "SENTRY_CAP", "REG_ROOT_CAP", "resw_lo_t", "resw_hi_t",
    "upermsw_t", "hmw_t", "hcmw_t", "hew_t", "cap_tval2_t", "fault_type", "fault_cause",
    "cap_hperms_t", "cap_report_perms_t", "cap_flags_t", "int_mode", "cap_fmt_t",
    "EMBEDDED_EXP", "IMPLIED_EXP", "cap_implied_exp_fmt_t", "cap_embedded_exp_fmt_t",
    "cap_cbounds_t", "cap_meta_data_t", "hperms", "uperms", "res_hi", "res_lo", "EF",
    "legalize_arch_perms", "get_cap_reg_flags", "set_cap_reg_flags",
    "is_offset_in_range", "bot3z", "add_b1000", "mask",
)


def _adapter_text() -> str:
    text = (find_root() / rtl.ADAPTER_PACKAGE).read_text(encoding="utf-8")
    return rtl.LINE_COMMENT_RE.sub("", rtl.BLOCK_COMMENT_RE.sub("", text))


def _adapter_carries_no_deleted_member() -> None:
    # Read from the tree rather than a sandbox, because what is held is the file the
    # row stands in the imported build. Comments go first, the header naming several
    # of these to say they are absent.
    bare = _adapter_text()
    ensure(re.search(r"^\s*package\s+cva6_cheri_pkg\s*;", bare, re.MULTILINE) is not None,
           "the adapter declares the imported package's own name")
    ensure(rtl._declared_modules(bare) == frozenset(),
           f"and no module, got {sorted(rtl._declared_modules(bare))!r}")
    imports = re.findall(r"\bimport\s+(\w+)::", bare)
    ensure(imports == ["vos_cheri_pkg"],
           f"it imports the format package and nothing else, got {imports!r}")
    hits = [name for name in _DELETED if re.search(rf"\b{re.escape(name)}\b", bare)]
    ensure(hits == [], f"a deletion-row member has grown back: {hits!r}")


def _cause_table_is_the_models() -> None:
    # Independently read the generated region's values; K-104 holds its bytes by
    # regeneration, and this comparison also checks what that generator emitted.
    root = find_root()
    causes = (root / "model/model/core/cap_causes.sail").read_text(encoding="utf-8")
    ext = (root / "model/model/core/types_ext.sail").read_text(encoding="utf-8")
    bare = _adapter_text()
    model = dict(re.findall(r"(CapEx_\w+)\s*=>\s*0b([01]+)", causes))
    ours = dict(re.findall(r"(CapEx_\w+)\s*=\s*\d+'b([01]+)", bare))
    ensure(len(model) == 11, f"the model states eleven cause codes, got {len(model)}")
    ensure(ours == model, f"the adapter's cause table is the model's, got {ours!r} "
                          f"against {model!r}")
    pcc_model = re.search(r"PCC_IDX\s*:\s*capreg_idx\s*=\s*0b([01]+)", causes)
    pcc_ours = re.search(r"PCC_IDX\s*=\s*\d+'b([01]+)", bare)
    ensure(pcc_model is not None and pcc_ours is not None
           and pcc_ours.group(1) == pcc_model.group(1),
           f"PCC reports as the model's index, got {pcc_ours!r} against {pcc_model!r}")
    exc_model = re.search(r"EXC_CHERI\s*<->\s*0b([01]+)", ext)
    exc_ours = re.search(r"CAP_EXCEPTION\s*=\s*(\d+)\s*;", bare)
    ensure(exc_model is not None and exc_ours is not None
           and int(exc_ours.group(1)) == int(exc_model.group(1), 2),
           f"the mcause code is the model's, got {exc_ours!r} against {exc_model!r}")


def _double_underscore_joins_one_name_space() -> None:
    # A declared name is reduced the way a netlist name is. Without that, a module whose
    # own name carries a double underscore joins to nothing and is reported at once as
    # inert and as unexplained: two findings out of one module, both false.
    declared = rtl._declared_modules("module vos_sram__bank ();\nendmodule\n")
    ensure(declared == frozenset({"vos_sram"}),
           f"the declared name reduces to its kind, got {sorted(declared)!r}")
    netlist = {rtl._kind("vos_sram__bank"), rtl._kind("vos_sram__bank__Vab12")}
    diff = rtl._diff(netlist, set(), dict.fromkeys(declared, "rtl/vos_sram.sv"), {})
    ensure(diff.introduced == ("vos_sram",) and diff.findings == 0,
           f"so the module is one introduction and no finding, got {diff!r}")


def _declared_modules_are_declarations() -> None:
    text = ("// module commented_out ();\n"
            "/* module blocked_out (); */\n"
            "package a_package;\nendpackage\n"
            "module vos_sram #(parameter int W = 8) ();\n"
            "endmodule\n"
            "  module vos_sram_bank ();\n"
            "  endmodule\n")
    found = rtl._declared_modules(text)
    ensure(found == frozenset({"vos_sram", "vos_sram_bank"}),
           f"the declarations read back as {sorted(found)!r}")


def _substitution_modules_read_both_sides() -> None:
    with sandbox_tree(_TREE) as root:
        introduced, displaced = rtl._substitution_modules(root, (_SRAM,))
    ensure(introduced == {"vos_sram": "rtl/vos_sram.sv"},
           f"the authored side read back as {introduced!r}")
    ensure(displaced == {"wt_dcache": _DCACHE, "wt_dcache_mem": _DCACHE_MEM},
           f"the imported side read back as {displaced!r}")


def _diff_names_an_authored_introduction() -> None:
    diff = rtl._diff({"cva6", "vos_sram"}, {"cva6", "wt_dcache"},
                     {"vos_sram": "rtl/vos_sram.sv"}, {"wt_dcache": _DCACHE})
    ensure(diff.introduced == ("vos_sram",),
           f"the authored addition is an introduction, got {diff.introduced!r}")
    ensure(diff.unexplained == (),
           f"and is not a finding, got {diff.unexplained!r}")
    ensure(diff.findings == 0, f"so the run has no finding, got {diff.findings}")


def _diff_still_fails_on_an_undeclared_addition() -> None:
    diff = rtl._diff({"cva6", "surprise"}, {"cva6"}, {}, {})
    ensure(diff.unexplained == ("surprise",),
           f"an addition no authored source declares is a finding, got "
           f"{diff.unexplained!r}")
    ensure(diff.findings == 1, f"and is counted, got {diff.findings}")


def _diff_keeps_the_parameters_removals_apart() -> None:
    diff = rtl._diff({"cva6", "vos_sram"}, {"cva6", "wt_dcache", "bht"},
                     {"vos_sram": "rtl/vos_sram.sv"}, {"wt_dcache": _DCACHE})
    ensure(diff.removed == ("bht",),
           f"only what no substitution accounts for is the parameters', got "
           f"{diff.removed!r}")
    ensure(diff.displaced == ("wt_dcache",),
           f"and what a replaced source declared is reported apart, got "
           f"{diff.displaced!r}")


def _diff_reports_an_authored_module_that_never_elaborated() -> None:
    diff = rtl._diff({"cva6"}, {"cva6"},
                     {"vos_sram": "rtl/vos_sram.sv"}, {})
    ensure(diff.inert == ("vos_sram",),
           f"an authored module in neither netlist is a finding, got {diff.inert!r}")
    ensure(diff.findings == 1, f"and is counted, got {diff.findings}")


def _drop_in_replacement_moves_nothing() -> None:
    # The commonest shape: an authored source declaring the name the imported one did.
    # Neither set moves, so the diff says nothing rather than saying it twice.
    diff = rtl._diff({"cva6", "store_unit"}, {"cva6", "store_unit"},
                     {"store_unit": "rtl/vos_store_unit.sv"},
                     {"store_unit": "core/store_unit.sv"})
    ensure(diff == rtl.Diff((), (), (), (), ()),
           f"a drop-in replacement partitions to nothing, got {diff!r}")


# Authored fixture in Verilator 5.052's NETLIST/modulesp schema. Two middle
# instances each contain two leaves, so four CELL declarations represent seven
# elaborated instances including the top. The two leaf specializations are one
# kind; package variables are declarations, but internal constant-pool nodes are not.
_JSON_INVENTORY = """{
  "type":"NETLIST", "modulesp":[
    {"type":"MODULE", "name":"top", "level":1, "stmtsp":[
      {"type":"VAR", "name":"signal"},
      {"type":"VARREF", "name":"signal"},
      {"type":"CELL", "name":"m0", "modName":"middle"},
      {"type":"CELL", "name":"m1", "modName":"middle"}]},
    {"type":"MODULE", "name":"middle", "level":2, "stmtsp":[
      {"type":"VAR", "name":"signal"},
      {"type":"BEGIN", "stmtsp":[
        {"type":"CELL", "name":"l0", "modName":"leaf__W1"},
        {"type":"CELL", "name":"l1", "modName":"leaf__W2"}]}]},
    {"type":"MODULE", "name":"leaf__W1", "level":3,
      "stmtsp":[{"type":"VAR", "name":"signal"}]},
    {"type":"MODULE", "name":"leaf__W2", "level":3,
      "stmtsp":[{"type":"VAR", "name":"signal"}]},
    {"type":"PACKAGE", "name":"config_pkg",
      "stmtsp":[{"type":"VAR", "name":"Width"}]}
  ], "miscsp":[{"type":"CONSTPOOL", "modulep":[
    {"type":"MODULE", "name":"@CONST-POOL@",
      "stmtsp":[{"type":"VAR", "name":"internal"}]}]}]
} """


def _json_inventory_preserves_hierarchy_and_declarations() -> None:
    with sandbox_tree({"inventory.json": _JSON_INVENTORY}) as root:
        actual = rtl._inventory(root / "inventory.json")
    ensure((actual.kinds, actual.cells, actual.variables) == ({"top", "middle", "leaf"}, 7, 5),
           f"module kinds, expanded cells and declaration counts differ: {actual!r}")
    none = (0,) * len(rtl.ARRAY_KINDS)
    ensure(actual.arrays == ((rtl.WHOLE_CORE, 1, none),
                             *((scope, 0, none) for scope in rtl.ARRAY_SCOPES),
                             (rtl.OUTSIDE, 1, none)),
           f"a netlist without memory arrays or caches counts none in every scope and "
           f"reaches no cache: {actual.arrays!r}")


# A netlist with both caches and one array outside either. The data cache's memory holds
# two cache-SRAM wrappers and one SRAM wrapper, each over one RAM primitive; the
# instruction cache holds two SRAM wrappers over one each; the top holds a spare SRAM.
# The two templates of one kind are one kind, and a template reached from two parents
# is counted at each instance. `nested` puts a second data cache inside the first, over
# one more SRAM wrapper, which is counted once. `icache=False` leaves the instruction
# cache's template out of the netlist and its instance out of the top, and
# `icache_arrays=False` keeps both and gives the template no cells, so the instruction
# cache is reached and holds no array. `icache_in_dcache` moves the instruction cache's
# instance from the top into the data cache, so the two cache rows overlap. `spares`
# is how many instances of the one spare SRAM template the top holds, so a template
# repeated outside every cache is counted at each instance.
def _array_netlist(*, nested: bool = False, icache: bool = True,
                   icache_arrays: bool = True, icache_in_dcache: bool = False,
                   spares: int = 1) -> str:
    def module(name: str, level: int, *cells: str) -> dict[str, object]:
        return {"type": "MODULE", "name": name, "level": level,
                "stmtsp": [{"type": "CELL", "name": f"u{i}", "modName": target}
                           for i, target in enumerate(cells)]}

    inner = [module("wt_dcache__N", 3, "sram__D")] if nested else []
    fetch: list[dict[str, object]] = []
    if icache and icache_arrays:
        fetch = [module("cva6_icache", 2, "sram__I", "sram__I"),
                 module("sram__I", 3, "prim_ram_1p__W")]
    elif icache:
        fetch = [module("cva6_icache", 2)]
    at_top = ["cva6_icache"] if icache and not icache_in_dcache else []
    in_dcache = ["cva6_icache"] if icache and icache_in_dcache else []
    return json.dumps({"type": "NETLIST", "modulesp": [
        module("cva6", 1, "wt_dcache", *at_top, *(["sram__S"] * spares)),
        module("wt_dcache", 2, "wt_dcache_mem", *(["wt_dcache__N"] if nested else []),
               *in_dcache),
        *inner,
        module("wt_dcache_mem", 3, "sram_cache__T", "sram_cache__T", "sram__D"),
        module("sram_cache__T", 4, "prim_ram_1p__W"),
        module("sram__D", 4, "prim_ram_1p__W"),
        *fetch,
        module("sram__S", 2, "prim_ram_1p__W"),
        module("prim_ram_1p__W", 5)]})


def _json_inventory_counts_memory_arrays_per_cache() -> None:
    with sandbox_tree({"inventory.json": _array_netlist()}) as root:
        actual = rtl._inventory(root / "inventory.json")
    ensure(rtl.ARRAY_KINDS == ("prim_ram_1p", "sram_cache", "sram")
           and rtl.ARRAY_SCOPES == ("wt_dcache", "cva6_icache"),
           "the fixture's expectations are in the inventory's own order")
    expected = ((rtl.WHOLE_CORE, 1, (6, 2, 4)), ("wt_dcache", 1, (3, 2, 1)),
                ("cva6_icache", 1, (2, 0, 2)), (rtl.OUTSIDE, 1, (1, 0, 1)))
    ensure(actual.arrays == expected,
           f"expanded array instances per scope differ, the spare SRAM alone outside "
           f"every cache: {actual.arrays!r}")
    ensure(actual.cells == 16, f"the arrays are part of the expanded cells: {actual.cells}")
    lines = rtl._array_lines({"curated": actual, "baseline": actual})
    ensure("a cache's label carries in parentheses how many instances of it the top "
           "reaches" in " ".join(line.strip() for line in lines[:2]),
           f"the header says what a cache's parenthesized figure is: {lines[:2]!r}")
    ensure(len(lines) == 3 + 2 * len(expected)
           and lines[3].split() == ["baseline", "whole", "core", "6", "2", "4"]
           and lines[-2].split() == ["curated", "under", "cva6_icache", "(1)", "2", "0", "2"]
           and lines[-1].split() == ["curated", "outside", "every", "cache", "1", "0", "1"],
           f"the report is one row per arm and scope, baseline first, each cache's label "
           f"carrying the instances reached and the outside row last: {lines!r}")
    with sandbox_tree({"inventory.json": _array_netlist(nested=True)}) as root:
        nested = rtl._inventory(root / "inventory.json")
    ensure(nested.arrays[:2] == ((rtl.WHOLE_CORE, 1, (7, 2, 5)), ("wt_dcache", 2, (4, 2, 2)))
           and nested.arrays[-1] == (rtl.OUTSIDE, 1, (1, 0, 1)),
           f"an array inside two data-cache instances is counted once: {nested.arrays!r}")
    with sandbox_tree({"inventory.json": _array_netlist(spares=2)}) as root:
        spare = rtl._inventory(root / "inventory.json")
    ensure(spare.arrays[0] == (rtl.WHOLE_CORE, 1, (7, 2, 5))
           and spare.arrays[-1] == (rtl.OUTSIDE, 1, (2, 0, 2)),
           f"two instances of the spare SRAM's template outside every cache are counted "
           f"twice there, as in the whole core: {spare.arrays!r}")
    # An instruction cache inside the data cache is in both cache rows, which then sum
    # past the whole core; the outside row is still what no cache encloses.
    with sandbox_tree({"inventory.json": _array_netlist(icache_in_dcache=True)}) as root:
        overlap = rtl._inventory(root / "inventory.json")
    ensure(overlap.arrays == ((rtl.WHOLE_CORE, 1, (6, 2, 4)), ("wt_dcache", 1, (5, 2, 3)),
                              ("cva6_icache", 1, (2, 0, 2)), (rtl.OUTSIDE, 1, (1, 0, 1))),
           f"the outside row is one walk, not the whole core less the cache rows: "
           f"{overlap.arrays!r}")


def _json_inventory_reports_an_absent_cache_as_absent() -> None:
    # A netlist with no instruction-cache template: its scope reaches no instance, so its
    # row says absent where a row of zeros would read as a cache present with no arrays.
    with sandbox_tree({"inventory.json": _array_netlist(icache=False)}) as root:
        actual = rtl._inventory(root / "inventory.json")
    ensure(actual.arrays == ((rtl.WHOLE_CORE, 1, (4, 2, 2)), ("wt_dcache", 1, (3, 2, 1)),
                             ("cva6_icache", 0, (0, 0, 0)), (rtl.OUTSIDE, 1, (1, 0, 1))),
           f"the instruction cache reaches no instance and holds no array: {actual.arrays!r}")
    lines = rtl._array_lines({"curated": actual})
    header = next((line for line in lines if rtl.ARRAY_KINDS[0] in line), "")
    row = lines[-2]
    ensure(lines[-3].split() == ["curated", "under", "wt_dcache", "(1)", "3", "2", "1"]
           and row.split() == ["curated", "under", "cva6_icache",
                               "absent:", "the", "top", "reaches", "none"]
           and lines[-1].split() == ["curated", "outside", "every", "cache", "1", "0", "1"],
           f"a cache the netlist lacks is reported absent, not as zeros: {lines!r}")
    first = header.find(rtl.ARRAY_KINDS[0]) + len(rtl.ARRAY_KINDS[0])
    ensure(bool(header) and 0 <= row.find("absent") < first and len(row) == len(header)
           and row.endswith("none"),
           f"the absent text spans the count columns, from inside the first to the end of "
           f"the last, rather than sitting in the first: {header!r} {row!r}")


def _json_inventory_reports_an_empty_cache_as_reached() -> None:
    # The converse: an instruction cache the top reaches that holds no array keeps its
    # reach and prints its zeros, so present-and-empty never reads as absent.
    with sandbox_tree({"inventory.json": _array_netlist(icache_arrays=False)}) as root:
        actual = rtl._inventory(root / "inventory.json")
    ensure(actual.arrays == ((rtl.WHOLE_CORE, 1, (4, 2, 2)), ("wt_dcache", 1, (3, 2, 1)),
                             ("cva6_icache", 1, (0, 0, 0)), (rtl.OUTSIDE, 1, (1, 0, 1))),
           f"the instruction cache is reached once and holds no array: {actual.arrays!r}")
    lines = rtl._array_lines({"curated": actual})
    ensure(lines[-2].split() == ["curated", "under", "cva6_icache", "(1)", "0", "0", "0"],
           f"a reached cache with no arrays is reported as zeros, not absent: {lines!r}")


def _json_inventory_checks_flat_counters() -> None:
    def check(*, extra: str | None = None, reached: int = 1, perf: bool = False,
              missing: str = "") -> None:
        bank = "csr_regfile__p123"
        cells = [{"type": "CELL", "modName": bank} for _ in range(reached)]
        declarations = [{"type": "VAR", "name": signal}
                        for signal in ("mip_q", "mie_q", "mcountinhibit_o") if signal != missing]
        if extra is not None:
            declarations.append({"type": "VAR", "name": extra})
        modules = [{"type": "MODULE", "name": "top", "level": 1, "stmtsp": cells},
                   {"type": "MODULE", "name": bank, "level": 2,
                    "stmtsp": [{"type": "BEGIN", "stmtsp": declarations}]}]
        if perf:
            cells.append({"type": "CELL", "modName": "perf_counters__p456"})
            modules.append({"type": "MODULE", "name": "perf_counters__p456", "level": 2})
        tree = json.dumps({"type": "NETLIST", "modulesp": modules})
        with sandbox_tree({"inventory.json": tree}) as root:
            rtl._inventory(root / "inventory.json", check_counters=True)

    check()
    for signal in ("cycle_q", "instret_d", "scounteren_q", "mhpmcounter31", "mhpmevent3", "mcountinhibit_q"):
        try:
            check(extra=signal)
        except ValueError as error:
            ensure(signal in str(error), f"counter not identified: {error}")
        else:
            raise AssertionError(f"elaborated counter accepted: {signal}")
    for change in (lambda: check(extra=""), lambda: check(reached=0), lambda: check(reached=2),
                   lambda: check(missing="mip_q"), lambda: check(perf=True)):
        try:
            change()
        except ValueError:
            continue
        raise AssertionError("accepted missing or malformed CSR bank or active performance module")


def _json_inventory_rejects_unresolved_hierarchy() -> None:
    broken = _JSON_INVENTORY.replace('"modName":"leaf__W1"', '"modName":"missing"')
    with sandbox_tree({"inventory.json": broken}) as root:
        try:
            rtl._inventory(root / "inventory.json")
        except ValueError as error:
            ensure("unresolved module 'missing'" in str(error),
                   f"an unresolved cell should be named, got {error}")
        else:
            raise AssertionError("an unresolved instance yielded an incomplete cell count")


def _json_inventory_rejects_absent_netlist() -> None:
    with sandbox_tree({"inventory.json": "{}"}) as root:
        try:
            rtl._inventory(root / "inventory.json")
        except ValueError as error:
            ensure("NETLIST" in str(error), "the refusal should identify the missing AST")
        else:
            raise AssertionError("an absent netlist yielded an empty inventory")


def _json_inventory_validates_all_definitions() -> None:
    defects = (
        {"type": "MODULE", "level": 3},
        {"type": "MODULE", "name": "leaf__W1", "level": 3},
        {"type": "MODULE", "name": "orphan", "level": 3,
         "stmtsp": [{"type": "CELL", "modName": "missing"}]},
        {"type": "MODULE", "name": "orphan", "level": 3,
         "stmtsp": [{"type": "CELL", "modName": "orphan"}]},
        "malformed definition",
    )
    for defect in defects:
        tree = json.loads(_JSON_INVENTORY)
        tree["modulesp"].append(defect)
        with sandbox_tree({"inventory.json": json.dumps(tree)}) as root:
            try:
                rtl._inventory(root / "inventory.json")
            except TypeError, ValueError:
                pass
            else:
                raise AssertionError(f"invalid module definition was silently accepted: {defect!r}")


def _primitives_are_the_integrators_and_sram_is_imported_unmodified() -> None:
    # The primitives come from the bring-up SoC's vendored tree, whose SRAM primitive
    # still spells the response port the imported wrapper connects, so the wrapper is
    # compiled from its own gitlink in both arms rather than from an adapted copy.
    ensure(rtl.PRIM == "upstream/mocha/hw/vendor/lowrisc_ip/ip"
           and rtl.PRIM.startswith(f"{rtl.PRIM_UPSTREAM}/"),
           f"elaboration must read the integrator's vendored primitives, got {rtl.PRIM!r}")
    wrapper = "common/local/util/sram.sv"
    tree = {**_TREE, f"{rtl.CORE}/{wrapper}": "module sram;\n.cfg_rsp_o( )\nendmodule\n",
            _FLIST: _MANIFEST + f"${{CVA6_REPO_DIR}}/{wrapper}\n"}
    with sandbox_tree(tree) as root:
        imported = root / rtl.CORE / wrapper
        for files in (_compose(root), _compose(root, _SRAM)):
            ensure(sum(Path(line) == imported for line in files.lines) == 1,
                   f"each arm compiles the imported wrapper itself, got {files.lines!r}")
            ensure(all(line.startswith(str(root / rtl.PRIM))
                       for line in files.lines[:1 + len(rtl.PRIM_PACKAGES)]),
                   f"the primitive headers come from one vendored tree, got {files.lines!r}")


def _sparse_mocha_without_primitives_is_refused_by_name() -> None:
    # A Mocha checkout narrowed to the UART cone devicescheck reads carries the vendored
    # tree's root and none of the primitives; each is named with the widening command.
    uart = f"{rtl.PRIM}/uart/rtl/uart_reg_pkg.sv"
    tree = {**_TREE, uart: "package uart_reg_pkg;\nendpackage\n"}
    for sub in rtl.SUBSTITUTIONS:
        tree.update(dict.fromkeys(sub.placed, "package authored;\nendpackage\n"))
        tree.update({f"{rtl.CORE}/{rel}": "package imported;\nendpackage\n"
                     for rel in sub.imported})
    widen = ("git -C upstream/mocha sparse-checkout add hw/vendor/lowrisc_ip/ip/prim "
             "hw/vendor/lowrisc_ip/ip/prim_generic")
    with sandbox_tree(tree) as root:
        ensure((root / rtl.PRIM).is_dir(), "the fixture carries the vendored tree's root")
        absent, hints = rtl._absent_inputs(root)
        ensure(absent == list(rtl.prim_inputs()),
               f"every primitive input is named, got {absent!r}")
        ensure(len(hints) == 1 and "git submodule update --init upstream/mocha" in hints[0],
               f"an unpopulated Mocha directory is initialized, got {hints!r}")
        (root / rtl.PRIM_UPSTREAM / ".git").write_text("gitdir: elsewhere\n",
                                                       encoding="utf-8")
        absent, hints = rtl._absent_inputs(root)
        ensure(absent == list(rtl.prim_inputs()) and len(hints) == 1 and widen in hints[0],
               f"a populated sparse Mocha checkout is widened, got {hints!r}")
        with (patch.object(rtl, "find_root", return_value=root),
              redirect_stdout(io.StringIO()) as said):
            code = rtl.cmd_filelist(Namespace(show=False))
        note = said.getvalue()
        ensure(code == 0 and widen in note and all(rel in note for rel in absent),
               f"filelist names the same inputs and remedy without refusing, got {note!r}")
        with (patch.object(rtl.env, "load"),
              patch.object(rtl, "_require_verilator", return_value="verilator"),
              patch.object(rtl, "find_root", return_value=root),
              redirect_stdout(io.StringIO()) as said):
            code = rtl.cmd_elaborate(Namespace(background=False))
        refusal = said.getvalue()
        ensure(code == 1 and widen in refusal
               and all(f"FAIL {rel} is not in this checkout" in refusal for rel in absent),
               f"elaborate refuses each missing input before the elaborator runs, "
               f"got {refusal!r}")
        for rel in rtl.prim_inputs():
            path = root / rel
            if rel.endswith(".sv"):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("// primitive\n", encoding="utf-8")
            else:
                path.mkdir(parents=True, exist_ok=True)
        ensure(rtl._absent_inputs(root) == ([], []),
               "a checkout carrying every primitive input is not refused")
        (root / _FLIST).unlink()
        (root / rtl.PRIM / rtl.PRIM_ASSERTIONS).unlink()
        (root / rtl.PRIM_UPSTREAM / ".git").unlink()
        absent, hints = rtl._absent_inputs(root)
        ensure(absent == [_FLIST, f"{rtl.PRIM}/{rtl.PRIM_ASSERTIONS}"] and len(hints) == 1
               and f"--init {rtl.CORE} {rtl.PRIM_UPSTREAM}`" in hints[0],
               f"two uninitialized gitlinks are one command, got {absent!r} {hints!r}")


def _elaboration_retains_raw_diagnostics_and_scopes_width_findings() -> None:
    with sandbox_tree({"rtl/authored source.sv": "", "run/scalar-width/changed.sv": ""}) as root:
        work = root / "run"
        authored = f"%Warning-WIDTHEXPAND: {root / 'rtl/authored source.sv'}:18:9: authored"
        changed = "%Warning-WIDTHTRUNC: scalar-width/changed.sv:6:11: transformed"
        unclassified = "%Warning-WIDTH: missing location"
        messages = (
            authored,
            changed,
            unclassified,
            "%Warning-WIDTHEXPAND: scalar-width/changed.sv:7:1: unchanged upstream line",
            f"%Warning-WIDTHTRUNC: {root / rtl.CORE / 'vendor/source.sv'}:6:11: upstream",
            "%Warning-UNUSEDPARAM: scalar-width/changed.sv:6:11: another advisory",
        )
        payload = "\n".join(messages).encode() + b"\nbytes: \xff\n"
        files = rtl.FileList(("imported.sv",), (), (), (), ())
        staged_file = (work / "scalar-width/changed.sv").resolve()
        stage = rtl_width.Staged((str(staged_file),), {staged_file: frozenset({6})})

        def run(argv: list[str], **options: object) -> subprocess.CompletedProcess[bytes]:
            ensure(options.get("stderr") == subprocess.STDOUT,
                   "both diagnostic streams go to the arm's own file")
            cast("BinaryIO", options["stdout"]).write(payload)
            status = 1 if argv[0] == "failing-verilator" else 0
            return subprocess.CompletedProcess(argv, status)

        with (patch.object(rtl.rtl_width, "stage", return_value=stage),
              patch.object(rtl.subprocess, "run", side_effect=run)):
            curated = rtl._elaborate("verilator", root, files, work / "curated.json", curated=True)
            baseline = rtl._elaborate("verilator", root, files, work / "baseline.json")
            failure = rtl._elaborate("failing-verilator", root, files, work / "failed.json",
                                     curated=True)
        ensure(curated == (0, [authored, changed, f"unrecognized width diagnostic location: "
                                                 f"{unclassified}"]),
               f"curated findings include changed or unclassified diagnostics, got {curated!r}")
        ensure(baseline == (0, []) and failure == (1, []),
               "stock diagnostics are advisory and process exit remains authoritative")
        for name in ("curated", "baseline", "failed"):
            ensure((work / f"{name}.log").read_bytes() == payload,
                   f"{name} keeps exact Verilator output irrespective of verdict")


def _width_refusal_preserves_both_arm_verdicts() -> None:
    with sandbox_tree({provenance.CONFIG: ""}) as root:
        work = root / "rtl-elaborate"
        environment = Namespace(lane_root=root, lane="fixture", log=lambda name: root / name)
        files = rtl.FileList((), (), (), (), ())
        for curated_code in (0, 7):
            def run(_binary: str, _source: Path, _inputs: rtl.FileList, ast: Path,
                    *, curated: bool, status: int = curated_code) -> tuple[int, list[str]]:
                ast.with_suffix(".log").write_text(ast.stem, encoding="utf-8")
                if curated and status:
                    return status, []
                ast.write_text(_JSON_INVENTORY, encoding="utf-8")
                return 0, ["curated-width-finding"] if curated else []

            with (patch.object(rtl.env, "load", return_value=environment),
                  patch.object(rtl, "find_root", return_value=root),
                  patch.object(rtl, "_require_verilator", return_value="verilator"),
                  patch.object(rtl, "_absent_inputs", return_value=([], [])),
                  patch.object(rtl, "_file_list", return_value=files),
                  patch.object(rtl, "_baseline_config", return_value=Path("stock.sv")),
                  patch.object(rtl, "_elaborate", side_effect=run),
                  redirect_stdout(io.StringIO()) as output):
                code = rtl.cmd_elaborate(Namespace(background=False))
            result = output.getvalue()
            required = "exit 7" if curated_code else "curated-width-finding"
            ensure(code == 1 and required in result,
                   f"both tool errors and width findings fail elaboration, got {result!r}")
            for name in ("curated", "baseline"):
                path = work / f"{name}.log"
                ensure(path.read_text(encoding="utf-8") == name and str(path) in result,
                       f"{name} diagnostics remain available and named on refusal")


def cases() -> list[Case]:
    return [
        Case("elaboration-retains-raw-diagnostics-and-scopes-width-findings",
             _elaboration_retains_raw_diagnostics_and_scopes_width_findings),
        Case("width-refusal-preserves-both-arm-verdicts", _width_refusal_preserves_both_arm_verdicts),
        Case("sparse-mocha-without-primitives-is-refused-by-name",
             _sparse_mocha_without_primitives_is_refused_by_name),
        Case("json-inventory-validates-all-definitions", _json_inventory_validates_all_definitions),
        Case("json-inventory-checks-flat-counters", _json_inventory_checks_flat_counters),
        Case("primitives-are-the-integrators-and-sram-is-imported-unmodified",
             _primitives_are_the_integrators_and_sram_is_imported_unmodified),
        Case("json-inventory-preserves-hierarchy-and-declarations",
             _json_inventory_preserves_hierarchy_and_declarations),
        Case("json-inventory-counts-memory-arrays-per-cache",
             _json_inventory_counts_memory_arrays_per_cache),
        Case("json-inventory-reports-an-absent-cache-as-absent",
             _json_inventory_reports_an_absent_cache_as_absent),
        Case("json-inventory-reports-an-empty-cache-as-reached",
             _json_inventory_reports_an_empty_cache_as_reached),
        Case("json-inventory-rejects-unresolved-hierarchy",
             _json_inventory_rejects_unresolved_hierarchy),
        Case("json-inventory-rejects-absent-netlist",
             _json_inventory_rejects_absent_netlist),
        Case("substitution-placed-once-at-the-first-line",
             _substitution_placed_once_at_the_first_line),
        Case("configuration-and-unreached-still-apply",
             _configuration_and_unreached_still_apply),
        Case("empty-table-composes-the-manifest-alone",
             _empty_table_composes_the_manifest_alone),
        Case("assertion-macros-precede-both-arms",
             _assertion_macros_precede_both_arms),
        Case("unmatched-declaration-is-a-refusal",
             _unmatched_declaration_is_a_refusal),
        Case("partly-matched-declaration-is-a-refusal",
             _partly_matched_declaration_is_a_refusal),
        Case("unreached-line-cannot-be-substituted",
             _unreached_line_cannot_be_substituted),
        Case("missing-authored-source-is-a-refusal",
             _missing_authored_source_is_a_refusal),
        Case("imported-source-the-checkout-lacks-is-a-refusal",
             _imported_source_the_checkout_lacks_is_a_refusal),
        Case("package-row-is-taken-and-attributes-nothing",
             _package_row_is_taken_and_attributes_nothing),
        Case("declared-row-is-taken-and-attributes-nothing",
             _declared_row_is_taken_and_attributes_nothing),
        Case("required-source-is-placed-once-and-refused-when-absent",
             _required_source_is_placed_once_and_refused_when_absent),
        Case("adapter-sits-in-both-declarations", _adapter_sits_in_both_declarations),
        Case("adapter-carries-no-deleted-member", _adapter_carries_no_deleted_member),
        Case("cause-table-is-the-models", _cause_table_is_the_models),
        Case("double-underscore-joins-one-name-space",
             _double_underscore_joins_one_name_space),
        Case("declared-modules-are-declarations", _declared_modules_are_declarations),
        Case("substitution-modules-read-both-sides",
             _substitution_modules_read_both_sides),
        Case("diff-names-an-authored-introduction",
             _diff_names_an_authored_introduction),
        Case("diff-still-fails-on-an-undeclared-addition",
             _diff_still_fails_on_an_undeclared_addition),
        Case("diff-keeps-the-parameters-removals-apart",
             _diff_keeps_the_parameters_removals_apart),
        Case("diff-reports-an-authored-module-that-never-elaborated",
             _diff_reports_an_authored_module_that_never_elaborated),
        Case("drop-in-replacement-moves-nothing", _drop_in_replacement_moves_nothing),
    ]
