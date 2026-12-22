// SPDX-License-Identifier: Apache-2.0
//
// The CHERI-CVA6 datapath uses this adapter under its cva6_cheri_pkg API.
// Qualified references in core/ and wildcard imports in cheri_unit.sv and
// csr_regfile.sv resolve here. [RTL substitutions](../tools/vos/cli/rtl.py#SUBSTITUTIONS)
//
// Package and API names follow core/include/cva6_cheri_pkg.sv at 0c7b3adf.
// Solderpad v0.51 permits the recorded Apache-2.0 election. The wrapper bodies
// implement the Sail model through vos_cheri_pkg. [Upstream licenses](../THIRD-PARTY.md)
//
// cap_reg_t aliases the model's decoded capability. Reads expand the five-bit
// permission code and writes narrow it. The imported build_config_pkg.sv
// derives PCLEN = $bits(cap_reg_t). R1b records both lanes' compiled widths.
//
// Every deletion in the [format delta](../docs/hardware/rtl-reparameterization-delta.md#21-the-format-package)
// stays out of this API. Bounds decode replaces cap_meta_data_t, cap_tval_t
// replaces cap_tval2_t, and perms_expand supplies the former report bitmap.
// Elaboration exposes stale references in parser order: missing types first,
// then removed members. Unmapped sites require a row in the width, permission
// or mode delta.
//
// Section 5 carries the ISAv9 causes, the register index (PCC outside the
// merged file), mtval = zero_extend(regnum @ code), and EXC_CHERI in mcause.
// K-104 checks the generated block. tools/run.py check --fix regenerates it.
// [Cause generator](../tools/vos/capcauses.py)
//
// The adapter lints against vos_cheri_pkg. Elaboration checks datapath use.
// The scoped DECLFILENAME waiver preserves the imported package name.

/* verilator lint_off DECLFILENAME */
package cva6_cheri_pkg;
/* verilator lint_on DECLFILENAME */

  import vos_cheri_pkg::*;
  export vos_cheri_pkg::*;

  // 1. Widths. All aliases follow the K-79-checked format package.

  localparam int unsigned XLEN = Xlen;
  // CLEN = XLEN. Capabilities and integers each occupy one register or word.
  localparam int unsigned CLEN = Xlen;
  localparam int unsigned CTLEN = Xlen + 1;
  localparam int unsigned CAP_ADDR_WIDTH = CapAddrWidth;
  localparam int unsigned CAP_M_WIDTH = CapMantissaWidth;
  localparam int unsigned CAP_E_WIDTH = CapEWidth;
  localparam int unsigned CAP_OTYPE_WIDTH = CapOTypeWidth;
  // The reset exponent is now maximal, reversing upstream zero-based tests.
  localparam int unsigned CAP_RESET_EXP = CapMaxE;
  localparam int unsigned CAP_MAX_EXP = CapMaxE;
  localparam cap_mant_t CAP_RESET_TOP = CapResetT;

  // 2. Types. Registers use decoded capabilities. Memory carries the tag
  // beside the packed bits. Address and length widths are 36 and 37 bits.

  typedef logic bool_t;
  typedef capability_t cap_reg_t;
  typedef struct packed {
    bool_t     tag;
    cap_bits_t bits;
  } cap_mem_t;
  typedef logic [CTLEN-1:0] capw_t;
  typedef cap_addr_t addrw_t;
  typedef cap_len_t addrwe_t;
  typedef cap_otype_t otypew_t;
  typedef cap_e_t ew_t;
  typedef cap_mant_t mw_t;
  typedef cap_stored_t_t cmw_t;

  // Narrowing returns the capability and exactness. The ISA excludes
  // CRAM, CRRL, CSetBoundsExact and the alignment mask (R-15-007k, R-08-011).
  typedef struct packed {
    cap_reg_t cap;
    bool_t    exact;
  } cap_reg_set_bounds_ret_t;

  // 3. Object types. Unsealed is all ones. Distinct forward-call and
  // backward-return sentries force the branch unit to select an edge
  // (R-15-071). A single SENTRY_CAP alias would hide that choice.

  localparam otypew_t UNSEALED_CAP = OTypeUnsealed;
  localparam otypew_t SENTRY_FWD_CAP = OTypeSentryFwd;
  localparam otypew_t SENTRY_BWD_CAP = OTypeSentryBwd;

  // 4. Reset capabilities. Composition grants separate execute and store
  // roots because their permissions cannot coexist (R-15-007l, R-15-007p).
  // The null transform makes an all-zero memory granule canonical NULL.

  localparam cap_reg_t REG_ROOT_CODE_CAP = RootCodeCap;
  localparam cap_reg_t REG_ROOT_DATA_CAP = RootDataCap;
  // The datapath's reset assigns these object-type roots (R-15-007p).
  localparam cap_reg_t REG_ROOT_SEAL_CAP = RootSealCap;
  localparam cap_reg_t REG_ROOT_UNSEAL_CAP = RootUnsealCap;
  localparam cap_reg_t REG_NULL_CAP = NullCap;
  localparam cap_mem_t MEM_NULL_CAP = '{tag: 1'b0, bits: capability_to_mem_bits(NullCap)};
  localparam bool_t MemNullCapIsZero = (MEM_NULL_CAP == '0);

  // 5. Generated causes, register index and trap-value packing

  // BEGIN GENERATED CAPABILITY EXCEPTIONS
  // Generated from model/model/core/cap_causes.sail and
  // model/model/core/types_ext.sail, with its mapped width from
  // model/model/core/types_common.sail and register widths from
  // model/model/core/types.sail, model/model/core/xlen.sail and
  // model/config/verifiedos.json; repair with tools/run.py check --fix.
  localparam int unsigned CapExCodeWidth = 5;
  localparam int unsigned CapRegIdxWidth = 6;
  localparam int unsigned CapRegFileIdxWidth = 5;

  typedef logic [CapExCodeWidth-1:0] cap_ex_code_t;
  typedef logic [CapRegIdxWidth-1:0] capreg_idx_t;

  typedef enum logic [CapExCodeWidth-1:0] {
    CapEx_None                         = 5'b00000,
    CapEx_LengthViolation              = 5'b00001,
    CapEx_TagViolation                 = 5'b00010,
    CapEx_SealViolation                = 5'b00011,
    CapEx_PermitExecuteViolation       = 5'b10001,
    CapEx_PermitLoadViolation          = 5'b10010,
    CapEx_PermitStoreViolation         = 5'b10011,
    CapEx_PermitLoadCapViolation       = 5'b10100,
    CapEx_PermitStoreCapViolation      = 5'b10101,
    CapEx_PermitStoreLocalCapViolation = 5'b10110,
    CapEx_AccessSystemRegsViolation    = 5'b11000
  } cap_ex_t;

  function automatic cap_ex_code_t CapExCode(cap_ex_t ex);
    return cap_ex_code_t'(ex);
  endfunction

  localparam capreg_idx_t PCC_IDX = 6'b100000;

  function automatic capreg_idx_t capreg_idx_of_regidx(logic [CapRegFileIdxWidth-1:0] r);
    return {{(CapRegIdxWidth - CapRegFileIdxWidth){1'b0}}, r};
  endfunction

  typedef struct packed {
    capreg_idx_t  regnum;
    cap_ex_code_t code;
  } cap_tval_t;

  function automatic logic [XLEN-1:0] capex_tval(cap_ex_t ex, capreg_idx_t regnum);
    cap_tval_t t;
    t.regnum = regnum;
    t.code   = CapExCode(ex);
    return {{(XLEN - $bits(cap_tval_t)){1'b0}}, t};
  endfunction

  localparam logic [XLEN-1:0] CAP_EXCEPTION = 28;
  // END GENERATED CAPABILITY EXCEPTIONS

  // 6. Register interface over the format package

  function automatic bool_t is_cap_reg_valid(cap_reg_t cap);
    return cap.tag;
  endfunction

  function automatic cap_reg_t set_cap_reg_valid(cap_reg_t cap, bool_t tag);
    cap_reg_t ret = cap;
    ret.tag = tag;
    return ret;
  endfunction

  function automatic cap_reg_t seal(cap_reg_t cap, otypew_t otype);
    return seal_cap(cap, otype);
  endfunction

  function automatic cap_reg_t unseal(cap_reg_t cap);
    return unseal_cap(cap);
  endfunction

  function automatic cap_reg_t set_cap_reg_otype(cap_reg_t cap, otypew_t otype);
    return seal_cap(cap, otype);
  endfunction

  // Bounds are valid exactly when decoded top >= base at the frozen widths.
  function automatic bool_t are_cap_reg_bounds_valid(cap_reg_t cap);
    return ~cap_bounds_malformed(cap);
  endfunction

  // Root bounds use the maximal (reset) exponent.
  function automatic bool_t are_cap_reg_bounds_root(cap_reg_t cap);
    return are_cap_reg_bounds_valid(cap) && (cap.e == CapResetE);
  endfunction

  // Decode derives the representable limit from the top three mantissa bits,
  // eliminating the upstream cap_meta_data_t argument.
  function automatic logic [XLEN-1:0] get_cap_reg_base(cap_reg_t cap);
    return get_cap_base_bits(cap);
  endfunction

  function automatic addrwe_t get_cap_reg_top(cap_reg_t cap);
    return get_cap_top_bits(cap);
  endfunction

  // The Sail length wraps. Upstream saturated it.
  function automatic addrwe_t get_cap_reg_length(cap_reg_t cap);
    return get_cap_length(cap);
  endfunction

  // Both setters check the move. They clear the tag for unrepresentable
  // moves, sealed inputs and addresses beyond the implemented space.
  function automatic cap_reg_t set_cap_reg_address(cap_reg_t cap, logic [XLEN-1:0] address);
    return set_cap_addr_checked(cap, address);
  endfunction

  function automatic cap_reg_t set_cap_reg_addr(cap_reg_t cap, logic [XLEN-1:0] address);
    return set_cap_addr_checked(cap, address);
  endfunction

  // Convert the API's base and length to Sail's base and top by adding
  // in the length's width.
  function automatic cap_reg_set_bounds_ret_t set_cap_reg_bounds(cap_reg_t cap, addrw_t base,
                                                                 addrwe_t lengthfull);
    cap_result_t r = set_cap_bounds(cap, base, lengthfull + {1'b0, base});
    return '{cap: r.cap, exact: r.ok};
  endfunction

  // The authority's cursor names one non-reserved object type. A strict
  // upper bound here is equivalent to a one-byte bounds check.
  // [Capability operations](../model/model/extensions/CHERI/cheri_insts.sail)
  function automatic cap_reg_t seal_with_key(cap_reg_t value, cap_reg_t key);
    logic permitted = key.tag && !is_cap_sealed(key) && cap_permit_seal(key)
                      && in_cap_bounds(key, cap_addr_bits(key), 1)
                      && key.address <= addrw_t'(CapMaxOType);
    cap_reg_t result = seal_cap(clear_tag_if_sealed(value), otypew_t'(key.address));
    return clear_tag_if(result, !permitted);
  endfunction

  function automatic cap_reg_t unseal_with_key(cap_reg_t value, cap_reg_t key);
    logic permitted = key.tag && !is_cap_sealed(key) && cap_permit_unseal(key)
                      && in_cap_bounds(key, cap_addr_bits(key), 1)
                      && is_cap_sealed(value) && !has_reserved_otype(value)
                      && key.address == addrw_t'(value.otype);
    cap_reg_t result = unseal_cap(value);
    if (!cap_global(key))
      result = set_cap_perms(result, get_cap_perms(result) & ~(cap_perms_t'(1) << PermGlobal));
    return clear_tag_if(result, !permitted);
  endfunction

  // 7. Memory interface. Apply the null XOR on stores and loads.
  // [Load path delta](../docs/hardware/rtl-reparameterization-delta.md#25-behaviour-the-frozen-format-requires-and-the-imported-tree-does-not-have)

  function automatic capw_t cap_reg_to_cap_mem(cap_reg_t cap);
    return {cap.tag, capability_to_mem_bits(cap)};
  endfunction

  function automatic cap_reg_t cap_mem_to_cap_reg(cap_mem_t cap);
    return mem_bits_to_capability(cap.tag, cap.bits);
  endfunction

  function automatic bool_t is_cap_mem_valid(capw_t cap);
    return cap[CTLEN-1];
  endfunction

  function automatic capw_t set_cap_mem_valid(capw_t cap, bool_t tag);
    capw_t ret = cap;
    ret[CTLEN-1] = tag;
    return ret;
  endfunction

endpackage
