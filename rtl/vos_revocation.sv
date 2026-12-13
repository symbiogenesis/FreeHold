// SPDX-License-Identifier: Apache-2.0
// [Mapped revocation and load filter](../docs/hardware/platform-device-contracts.md#mapped-revocation-and-load-filter)
module vos_revocation
  import vos_soc_map_pkg::*;
  import vos_cheri_pkg::*;
(
  input logic clk_i, reset_i,
  // The mapped port checks authority, access kind and write strobes.
  input logic req_valid_i, req_write_i,
  input logic [63:0] req_offset_i, req_data_i,
  input logic [4:0] req_bytes_i,
  output logic rsp_valid_o, rsp_error_o,
  output logic [63:0] rsp_data_o,

  // Capability result after load permission stripping. The lookup neither
  // reads through the device port nor changes the tag stored in memory.
  input cap_bits_t load_data_i,
  input logic load_tag_i,
  output cap_bits_t filtered_data_o,
  output logic filtered_tag_o
);
  localparam logic [63:0] Bytes = VosApertures[VosApRevocation].size;
  localparam int unsigned Words = int'(Bytes >> 3);
  localparam int unsigned IndexBits = Words > 1 ? $clog2(Words) : 1;
  logic [Words-1:0][63:0] bitmap_q;
  logic [IndexBits-1:0] word_index;
  logic [63:0] base, granule;
  logic covered, revoked;

  initial begin
    if (CapAddrWidth != VosPhysAddrBits || CapSize != 8 || Bytes[2:0] != 0 ||
        Bytes < 8 || Bytes[63:32] != 0 || VosRevocationBytes > (Bytes << 6))
      $fatal(1, "revocation bitmap does not match the scalar memory geometry");
  end

  assign word_index = IndexBits'(req_offset_i >> 3);
  assign rsp_valid_o = req_valid_i && !reset_i;
  assign rsp_error_o = rsp_valid_o &&
                       (req_bytes_i != 8 || req_offset_i[2:0] != 0 || req_offset_i >= Bytes);
  assign rsp_data_o = rsp_valid_o && !rsp_error_o && !req_write_i ? bitmap_q[word_index] : '0;

  always_ff @(posedge clk_i) begin
    if (reset_i)
      bitmap_q <= '0;
    else if (rsp_valid_o && !rsp_error_o && req_write_i)
      bitmap_q[word_index] <= req_data_i;
  end

  // [Base-keyed lookup](../model/model/core/revocation.sail#revocation_revoked)
  assign base = get_cap_base_bits(mem_bits_to_capability(load_tag_i, load_data_i));
  assign covered = base >= VosRevocationBase && base - VosRevocationBase < VosRevocationBytes;
  assign granule = (base - VosRevocationBase) >> Log2CapSize;
  assign revoked = covered && bitmap_q[IndexBits'(granule >> 6)][granule[5:0]];
  assign filtered_data_o = load_data_i;
  assign filtered_tag_o = !reset_i && load_tag_i && !revoked;
endmodule
