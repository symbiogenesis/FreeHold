// SPDX-License-Identifier: Apache-2.0
// Frozen transport and store-lane helpers, owned by cap_format.sail.
package vos_scalar_width_pkg;
  import vos_cheri_pkg::*;
  import vos_soc_map_pkg::*;
  localparam int unsigned MemoryBits = CapWidth;
  localparam int unsigned RegisterBits = $bits(capability_t);
  localparam int unsigned PccBits = RegisterBits;
  localparam int unsigned ByteLaneBits = $clog2(CapSize);

  function automatic logic [MemoryBits-1:0] align_store(
      logic [3:0] address, logic [MemoryBits-1:0] data);
    int unsigned shift_bits = int'(address[ByteLaneBits-1:0]) * 8;
    return (data << shift_bits) | (data >> (MemoryBits - shift_bits));
  endfunction

  // Only aligned scalar writes wholly in first-class SRAM may leave
  // retirement ahead of their write response (R-15-015b). Other requests
  // wait at commit, including those the fabric will reject.
  function automatic logic bufferable_store(logic [63:0] address, logic [2:0] size);
    logic [63:0] bytes;
    bytes = 64'd1 << size;
    if (size > 3 || |address[63:VosPhysAddrBits] || (address & (bytes - 1)) != 0)
      return 1'b0;
    for (int i = 0; i < VosRegionCount; i++)
      if (VosRegions[i].first_class && !VosRegions[i].io && VosRegions[i].writable &&
          VosRegions[i].base <= address && address + bytes <= VosRegions[i].base + VosRegions[i].size)
        return 1'b1;
    return 1'b0;
  endfunction

  // The merged register file's integer view:
  // [regval_from_reg](../model/model/core/reg_type.sail#regval_from_reg) and
  // [regval_into_reg](../model/model/core/reg_type.sail#regval_into_reg).
  // A register holds the decoded capability, so its integer reading is the memory
  // form and not a slice of the record:
  // the low 36 bits of both are the address, and the upper 28 differ. An
  // integer write decodes the integer's bits untagged. Reading back returns the
  // integer: the packed form's decode copies every field or, for the exponent,
  // keeps the case flag that re-encodes it, and the null transform cancels. The
  // width check exercises that over a finite set of integers.
  function automatic logic [MemoryBits-1:0] reg_to_int(capability_t r);
    return capability_to_mem_bits(r);
  endfunction

  function automatic capability_t int_to_reg(logic [MemoryBits-1:0] x);
    return int_to_cap(x);
  endfunction
endpackage
