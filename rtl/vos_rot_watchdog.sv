// SPDX-License-Identifier: Apache-2.0
// [Window and stop input](../docs/hardware/platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust)
module vos_rot_watchdog
  import vos_soc_map_pkg::*;
  import device_registers_pkg::*;
#(
  // Unconfigured builds grant no management access.
  parameter int unsigned RotHart = 65536, Early = 1, Late = 2
) (
  input logic clk_i, reset_i,
  // Held in the source domain until platform reset. All other inputs
  // are synchronous to the independent watchdog clock.
  input logic scalar_stop_i,
  input logic entropy_valid_i,
  input logic [63:0] entropy_i,
  input logic req_valid_i,
  output logic req_ready_o,
  input logic [15:0] req_hart_i,
  input logic [63:0] req_addr_i, req_data_i,
  input logic [4:0] req_bytes_i,
  input logic [7:0] req_strb_i,
  input logic req_authorized_i, req_ordinary_i, req_write_i, req_fetch_i, req_tag_i,
  output logic rsp_valid_o, rsp_error_o,
  input logic rsp_ready_i,
  output logic [63:0] rsp_data_o,
  output logic route_o, arm_o, pet_o,
  output logic [63:0] ticks_o, challenge_o,
  output logic bite_o
);
  initial if (Early == 0 || Early >= Late) $fatal(1, "invalid watchdog window");

  (* ASYNC_REG = "TRUE" *) logic [1:0] stop_sync_q;
  always_ff @(posedge clk_i) begin
    if (reset_i) stop_sync_q <= '0;
    else stop_sync_q <= {stop_sync_q[0], scalar_stop_i};
  end

  // [MMIO acceptance](../docs/hardware/platform-device-contracts.md#watchdog-register-port)
  // The fabric supplies a trusted source ID independently of its access decision.
  logic aperture, dtb, memory, decode_error, issue, allowed, readable, pending_q;
  logic [$clog2(VosApertureCount)-1:0] endpoint;
  logic [63:0] offset, read_data;
  vos_device_route route(
    .addr_i(req_addr_i[VosPhysAddrBits-1:0]), .bytes_i(req_bytes_i),
    .write_i(req_write_i), .fetch_i(req_fetch_i), .ordinary_i(req_ordinary_i),
    .aperture_o(aperture), .aperture_index_o(endpoint),
    .dtb_o(dtb), .memory_o(memory), .error_o(decode_error));

  assign req_ready_o = !reset_i && (!pending_q || rsp_ready_i);
  assign rsp_valid_o = !reset_i && pending_q;
  assign issue = req_valid_i && req_ready_o;
  assign route_o = issue && req_addr_i[63:VosPhysAddrBits] == 0 && aperture && !decode_error && !dtb && !memory &&
                   endpoint == $bits(endpoint)'(VosApWatchdog);
  assign allowed = route_o && 32'(req_hart_i) == RotHart && req_authorized_i &&
                   !req_fetch_i && req_bytes_i == 8 &&
                   (!req_write_i || (req_strb_i == 8'hff && !req_tag_i));
  assign offset = req_addr_i - VosApertures[VosApWatchdog].base;
  assign arm_o = allowed && req_write_i && offset == WATCHDOG_ARM_OFFSET;
  assign pet_o = allowed && req_write_i && offset == WATCHDOG_PET_OFFSET;

  always_comb begin
    readable = allowed && !req_write_i;
    case (offset)
      WATCHDOG_NONCE_OFFSET: read_data = challenge_o;
      WATCHDOG_TICKS_OFFSET: read_data = ticks_o;
      WATCHDOG_BITTEN_OFFSET: read_data = 64'(bite_o);
      WATCHDOG_EARLY_OFFSET: read_data = 64'(Early);
      WATCHDOG_LATE_OFFSET: read_data = 64'(Late);
      default: begin
        readable = 1'b0;
        read_data = '0;
      end
    endcase
  end

  // Snapshot reads before this edge's tick. The command store completes
  // even if the response to the challenge is wrong and trips the watchdog.
  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      pending_q <= 1'b0;
      rsp_error_o <= 1'b0;
      rsp_data_o <= '0;
    end else if (issue || rsp_ready_i) begin
      pending_q <= issue;
      rsp_error_o <= issue && !(readable || arm_o || pet_o);
      rsp_data_o <= readable ? read_data : '0;
    end
  end

  logic accepted;
  logic [63:0] next_challenge;
  assign accepted = req_data_i != 0 && req_data_i == challenge_o &&
                    ticks_o >= 64'(Early) && ticks_o <= 64'(Late);
  assign next_challenge = !entropy_valid_i ? '0 : entropy_i == 0 ? '1 : entropy_i;

  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      ticks_o <= '0;
      challenge_o <= '0;
      bite_o <= 1'b0;
    end else if (!bite_o) begin
      if (stop_sync_q[1] || (pet_o && !accepted)) begin
        bite_o <= 1'b1;
        challenge_o <= '0;
      end else if (arm_o || pet_o) begin
        ticks_o <= '0;
        challenge_o <= next_challenge;
      end else begin
        // [Expiration](../model/model/sys/rot.sail#watchdog_advance)
        // The first expired tick fits even for a 32-bit all-ones limit.
        ticks_o <= ticks_o + 1'b1;
        if (ticks_o == 64'(Late)) begin
          bite_o <= 1'b1;
          challenge_o <= '0;
        end
      end
    end
  end
endmodule
