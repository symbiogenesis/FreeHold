// SPDX-License-Identifier: Apache-2.0
// [Window and stop input](../docs/hardware/platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust)
module vos_rot_watchdog #(
  parameter int unsigned Early = 1, Late = 2
) (
  input logic clk_i, reset_i,
  // Held in the source domain until platform reset. All other inputs
  // are synchronous to the independent watchdog clock.
  input logic scalar_stop_i,
  input logic arm_i, pet_i, entropy_valid_i,
  input logic [63:0] response_i, entropy_i,
  output logic [63:0] ticks_o, challenge_o,
  output logic bite_o
);
  initial if (Early == 0 || Early >= Late) $fatal(1, "invalid watchdog window");

  (* ASYNC_REG = "TRUE" *) logic [1:0] stop_sync_q;
  always_ff @(posedge clk_i) begin
    if (reset_i) stop_sync_q <= '0;
    else stop_sync_q <= {stop_sync_q[0], scalar_stop_i};
  end

  logic accepted;
  logic [63:0] next_challenge;
  assign accepted = response_i != 0 && response_i == challenge_o &&
                    ticks_o >= 64'(Early) && ticks_o <= 64'(Late);
  assign next_challenge = !entropy_valid_i ? '0 : entropy_i == 0 ? '1 : entropy_i;

  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      ticks_o <= '0;
      challenge_o <= '0;
      bite_o <= 1'b0;
    end else if (!bite_o) begin
      if (stop_sync_q[1] || (pet_i && (arm_i || !accepted))) begin
        bite_o <= 1'b1;
        challenge_o <= '0;
      end else if (arm_i || pet_i) begin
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
