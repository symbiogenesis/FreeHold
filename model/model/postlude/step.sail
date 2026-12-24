// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// The emulator fetch-execute-interrupt dispatch loop.

register hart_state : HartState = HART_ACTIVE()

private union Step = {
  Step_Pending_Interrupt  : InterruptType,
  Step_Ext_Fetch_Failure  : ext_fetch_addr_error,
  Step_Fetch_Failure      : (virtaddr, ExceptionType),
  Step_Execute            : (ExecutionResult, instbits),
  Step_Waiting            : WaitReason,
}

private function run_hart_waiting(_step_no : nat, wr: WaitReason, instbits : instbits, exit_wait : bool) -> Step = {
  // successfully interrupted waits
  if shouldWakeForInterrupt() then {
    if   get_config_print_instr()
    then print_log("interrupt exit from " ^ wait_name(wr) ^ " state at PC " ^ bits_str(PC));

    // The waiting instruction retires successfully.  The
    // pending interrupts will be handled in the next step.
    hart_state = HART_ACTIVE();
    return Step_Execute(Retire_Success(), instbits)
  };

  match (wr, exit_wait) {
    // Transition out of waiting states as instructed.
    (WAIT_WFI, true) => {
      if   get_config_print_instr()
      then print_log("forced exit from " ^ wait_name(WAIT_WFI) ^ " state at PC " ^ bits_str(PC));

      hart_state = HART_ACTIVE();
      // The bounded-wait illegal-instruction case applied to WFI
      // executed below machine mode, and there is no mode below
      // machine mode.
      Step_Execute(Retire_Success(), instbits);
    },
    // remain waiting
    (_, false) => {
      if   get_config_print_instr()
      then print_log("remaining in " ^ wait_name(wr) ^ " state at PC " ^ bits_str(PC));
      Step_Waiting(wr)
    }
  }
}

private function run_hart_active(step_no: nat) -> Step = {
  match dispatchInterrupt() {
    Some(intr) => return Step_Pending_Interrupt(intr),
    None() => (),
  };
  match ext_fetch_hook(fetch()) {
    // extension error
    F_Ext_Error(e)   => Step_Ext_Fetch_Failure(e),
    // standard error
    F_Error(e, addr) => Step_Fetch_Failure(Virtaddr(addr), e),
    // non-error case: one word, whatever its low two bits are. A word this
    // machine allocates no encoding to reaches `ILLEGAL` through the wildcard
    // `encdec` clause and traps with the whole word in `mtval`, which is the
    // route every unallocated point takes (R-15-014, postlude/insts_end.sail).
    F_Base(w) => {
      sail_instr_announce(w);
      fetch_callback(w);
      let instbits : instbits = w;
      let instruction = if has_decode_cache() then ext_decode_cached(w) else ext_decode(w);
      if   get_config_print_instr()
      then {
        print_log_instr("[" ^ dec_str(step_no) ^ "]: " ^ bits_str(PC) ^ " (" ^ bits_str(w) ^ ") " ^ to_str(instruction), zero_extend(PC));
      };
      nextPC = PC + 0x0000000000000004;
      let result : ExecutionResult = match execute(instruction) {
        ExecuteAs(other_inst) => execute(other_inst),
        result => result,
      };
      Step_Execute(result, instbits)
    }
  }
}

private function wait_is_nop(wr : WaitReason) -> bool =
  match wr {
    WAIT_WFI     => config platform.wfi_is_nop,
  }

// The `try_step` function is the main internal driver of the Sail
// model. It performs the fetch-decode-execute for an instruction. It
// is also the primary interface to the non-Sail execution harness.
//
// A "step" is a full execution of an instruction, resulting either
// in its retirement or a trap. WFI and WRS instructions can cause
// the model to wait (hart_state is HART_WAITING), in which case
// a step has not happened and `try_step()` returns true. Otherwise
// it returns false. A latched core fail-stop also returns true without
// fetching, retiring or changing PC; the platform services the RoT bite.
//
// * step_no: the current step number; this is maintained by the
//            non-Sail harness and is incremented when `try_step()`
//            returns false.
// * exit_wait: if true, and the model is waiting (HART_WAITING)
//              then it will wake up (switch to HART_ACTIVE) and
//              complete the WFI/WRS instruction, either successfully
//              retiring it or causing an illegal instruction
//              exception depending on mstatus[TW]. `exit_wait`
//              only affects the behaviour if the model is already
//              waiting from a previous WFI/WRS. It doesn't affect
//              WFI/WRS instructions executed in the same call of
//              `try_step()` (but see `wait_is_nop()`).
//
function try_step(step_no : nat, exit_wait : bool) -> bool = {
  if trap_fail_stop then { report_core_trap_failure(); return true };
  // for step extensions
  ext_pre_step_hook();

  let step_val : Step = match hart_state {
      HART_WAITING(wr, instbits) => run_hart_waiting(step_no, wr, instbits, exit_wait),
      HART_ACTIVE()              => run_hart_active(step_no),
    };

  match step_val {
    Step_Pending_Interrupt(intr) => {
      if   get_config_print_instr()
      then print_bits("Handling interrupt: ", interruptType_bits(intr));
      handle_interrupt(intr)
    },
    Step_Ext_Fetch_Failure(e) => ext_handle_fetch_check_error(e),
    Step_Fetch_Failure(vaddr, e) => handle_exception(bits_of(vaddr), e),
    Step_Waiting(_) => assert(hart_is_waiting(hart_state), "cannot be Waiting in a non-Wait state"),
    Step_Execute(Retire_Success(), _) => assert(hart_is_active(hart_state)),
    // We only support one level of ExecuteAs redirection, primarily intended
    // for compressed instructions (though it can be used elsewhere). If there
    // is more than one ExecuteAs indirection we'll get to here. This isn't supported.
    Step_Execute(ExecuteAs(_), _) => internal_error(__FILE__, __LINE__, "Multiple chained ExecuteAs (only one redirection is supported)."),
    // standard errors
    Step_Execute(Trap(exc, pc), _) => set_next_pc(exception_handler(exc, pc)),
    Step_Execute(Illegal_Instruction(), instbits) => handle_exception(zero_extend(instbits), E_Illegal_Instr()),
    Step_Execute(Enter_Wait(wr), instbits) => {
      if wait_is_nop(wr) then {
        // This is the same as the RETIRE_OK case.
        assert(hart_is_active(hart_state));
      } else {
        // Transition into the wait state.
        if   get_config_print_instr()
        then print_log("entering " ^ wait_name(wr) ^ " state at PC " ^ bits_str(PC));

        hart_state = HART_WAITING(wr, instbits);
      }
    },
    // errors from extensions
    Step_Execute(Ext_CSR_Check_Failure(), _) => ext_check_CSR_fail(),
    Step_Execute(Ext_ControlAddr_Check_Failure(e), _) => ext_handle_control_check_error(e),
    Step_Execute(Ext_DataAddr_Check_Failure(e), _) => ext_handle_data_check_error(e),
    Step_Execute(Ext_XRET_Priv_Failure(), _) => ext_fail_xret_priv(),
  };

  if trap_fail_stop then { report_core_trap_failure(); return true };

  match hart_state {
    HART_WAITING(_) => true,
    HART_ACTIVE() => {
      tick_pc();

      let retired : bool = match step_val {
        Step_Execute(Retire_Success(), _) => true,
        // WFI, WRS.{STO, NTO} retire immediately if the model is configured
        // to treat them as a nop.  Otherwise they always wait for at least
        // one call of `try_step()`.
        Step_Execute(Enter_Wait(wr), _) if wait_is_nop(wr) => true,
        _ => false,
      };

      // The trace order field counts retires. This is not `minstret`,
      // which is deleted with the performance counters (R-15-077), so
      // nothing inhibits or writes it.
      if retired then retire_count = retire_count + 0x0000000000000001;

      // Record the next PC for RVFI.
      // TODO: Remove this and implement it in C.
      if get_config_rvfi() then {
        rvfi_pc_data[rvfi_pc_wdata] = zero_extend(get_arch_pc())
      };

      // For step extensions
      ext_post_step_hook();

      if retired then instret_callback();

      // Return that we have stepped and are not waiting.
      false
    }
  }
}

function loop () : unit -> nat = {
  var i : nat = 0;
  var step_no : nat = 0;
  while not(htif_done) & not(trap_fail_stop) do {
    // This standalone loop always exits immediately out of waiting
    // states.
    let waiting = try_step(step_no, true);
    if not(waiting) then {
      step_no = step_no + 1;
      if get_config_print_instr() then {
        print_step()
      };
      sail_end_cycle()
    };

    if not(waiting) & not(htif_done) then {
      // update time
      i = i + 1;
      if i == plat_insns_per_tick then {
        tick_clock();
        i = 0;
      }
    }
  };

  if trap_fail_stop then {
    print_endline("Fail-stop: synchronous fault on a live trap path; RoT bite latched");
    return 1
  };
  let exit_val = unsigned(htif_exit_code);
  if exit_val == 0
    then print_endline("SUCCESS")
    else print_int("FAILURE: ", exit_val);
  exit_val
}

// Termination measures for loops are not supported by the Lean backend, so they
// should be guarded by this condition:
$iftarget rocq

// The top-level loop isn't terminating, but we put a limit so that it can still
// be included in the Coq output
termination_measure loop while 100

$endif
