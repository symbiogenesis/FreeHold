// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>

#include "vos_elastic_exec.h"

static uint32_t g_checks = 0u;

#define CHECK_MSG(cond, msg)                                                           \
  do {                                                                                 \
    ++g_checks;                                                                        \
    if (!(cond)) {                                                                     \
      fprintf(stderr, "FAIL elastic_exec check %u line %d: %s\n", g_checks, __LINE__,  \
              (msg));                                                                  \
      return 1;                                                                        \
    }                                                                                  \
  } while (0)

static struct vos_machine make_test_machine(void)
{
  struct vos_machine machine = {0};
  machine.csr_count = 4u;
  machine.roster[0] = (struct vos_csr_row){.csr = 0x100u, .nameable = 1u, .zeroized = 0u};
  machine.roster[1] = (struct vos_csr_row){.csr = 0x101u, .nameable = 1u, .zeroized = 1u};
  machine.roster[2] = (struct vos_csr_row){.csr = 0x102u, .nameable = 0u, .zeroized = 0u};
  machine.roster[3] = (struct vos_csr_row){.csr = 0x103u, .nameable = 1u, .zeroized = 0u};
  machine.pending_swapped = 1u;
  machine.rotation_swaps_pending = 1u;
  machine.pending_static_mask = 0x0fu;
  return machine;
}

static struct vos_context make_test_context(uint64_t seed)
{
  struct vos_context ctx = {0};
  for (uint32_t r = 0u; r < VOS_REGISTER_COUNT; ++r) {
    ctx.reg[r].value = seed * 100u + r;
    ctx.reg[r].tag = (uint8_t)((seed + r) & 1u);
  }
  for (uint32_t c = 0u; c < VOS_MAX_CSRS; ++c) {
    ctx.csr[c] = seed * 1000u + c + 1u;
  }
  ctx.pending = seed * 17u + 3u;
  return ctx;
}

static struct vos_frame make_test_frame(uint32_t reserved_tenant,
                                        uint32_t first_discretionary,
                                        uint32_t second_discretionary)
{
  struct vos_frame frame = {0};
  frame.major_frame = 300u;
  frame.phase_offset = 10u;
  frame.reserved_count = 1u;
  frame.slot_count = 3u;
  frame.slots[0] = (struct vos_slot){.width = 50u, .offset = 0u,
                                     .bound = 40u, .period = 300u, .tenant = reserved_tenant};
  frame.slots[1] = (struct vos_slot){.width = 100u, .offset = 50u,
                                     .bound = 80u, .period = 300u, .tenant = first_discretionary};
  frame.slots[2] = (struct vos_slot){.width = 100u, .offset = 150u,
                                     .bound = 80u, .period = 300u, .tenant = second_discretionary};
  return frame;
}

static int test_general_csr_restore_and_static_elision(void)
{
  const struct vos_machine machine = make_test_machine();
  const struct vos_context successor = make_test_context(1u);
  const struct vos_context pre = make_test_context(2u);
  struct vos_context post = {0};
  struct vos_restore_receipt receipt = {0};

  /* StaticSlotManifest with VS=Off, XS=Off allows vmclear elision. */
  const struct vos_static_slot_manifest manifest_off = {.vs_off = 1u, .xs_off = 1u};
  CHECK_MSG(vos_elastic_static_slot_switch(&machine, &manifest_off, &successor,
                                           &pre, &post, &receipt) ==
                VOS_ELASTIC_OK,
            "static switch with VS/XS=Off must succeed");
  CHECK_MSG(receipt.vmclear_executed == 0u && post.csr[1] == pre.csr[1],
            "static switch with VS/XS=Off elides vmclear");
  struct vos_machine retain_on_rotation = machine;
  retain_on_rotation.rotation_swaps_pending = 0u;
  CHECK_MSG(vos_elastic_static_slot_switch(&retain_on_rotation, &manifest_off, &successor,
                                           &pre, &post, &receipt) == VOS_ELASTIC_OK &&
                receipt.pending_written && post.pending == successor.pending,
            "static switch still writes pending when same-label rotation retains it");

  /* StaticSlotManifest with VS=On or XS=On must execute vmclear and zeroize CSR[1]. */
  const struct vos_static_slot_manifest manifest_vs_on = {.vs_off = 0u, .xs_off = 1u};
  CHECK_MSG(vos_elastic_static_slot_switch(&machine, &manifest_vs_on, &successor,
                                           &pre, &post, &receipt) ==
                VOS_ELASTIC_OK,
            "static switch with VS!=Off must succeed");
  CHECK_MSG(receipt.vmclear_executed == 1u && post.csr[1] == 0u &&
                post.csr[0] == successor.csr[0] && post.csr[2] == pre.csr[2] &&
                post.csr[3] == successor.csr[3],
            "static switch with VS!=Off must execute vmclear and restore CSRs");

  /* Incomplete CSR restoration must be refused. */
  struct vos_restore_receipt incomplete = receipt;
  incomplete.csr_written[3] = 0u;
  CHECK_MSG(vos_elastic_verify_restore(&machine, &successor, &pre, &post, 1, 1, &incomplete) ==
                VOS_ELASTIC_ERR_INCOMPLETE_RESTORE,
            "incomplete CSR restore must be refused");

  struct vos_context bad_post = post;
  bad_post.csr[1] = pre.csr[1];
  CHECK_MSG(vos_elastic_verify_restore(&machine, &successor, &pre, &bad_post, 1, 1, &receipt) ==
                VOS_ELASTIC_ERR_WRONG_CSR_DISPOSITION,
            "unzeroed zeroizable CSR must be refused");

  /* A complete receipt cannot substitute for exact slot values and tags.
   * Check every register, including zero and the final restore base. */
  for (uint32_t r = 0u; r < VOS_REGISTER_COUNT; ++r) {
    bad_post = post;
    bad_post.reg[r].value ^= UINT64_C(1);
    CHECK_MSG(vos_elastic_verify_restore(&machine, &successor, &pre, &bad_post, 1, 1, &receipt) ==
                  VOS_ELASTIC_ERR_INCOMPLETE_RESTORE,
              "wrong register value must be refused even with equal tag");
    bad_post = post;
    bad_post.reg[r].tag ^= 1u;
    CHECK_MSG(vos_elastic_verify_restore(&machine, &successor, &pre, &bad_post, 1, 1, &receipt) ==
                  VOS_ELASTIC_ERR_INCOMPLETE_RESTORE,
              "wrong register tag must be refused even with equal value");
  }

  incomplete = receipt;
  incomplete.reg_written_mask = UINT32_MAX ^ 1u;
  CHECK_MSG(vos_elastic_verify_restore(&machine, &successor, &pre, &post, 1, 1, &incomplete) ==
                VOS_ELASTIC_ERR_INCOMPLETE_RESTORE,
            "incomplete register restore must be refused");
  return 0;
}

static int test_table_permutation_and_boundary_swap(void)
{
  const struct vos_frame base = make_test_frame(10u, 20u, 30u);
  const struct vos_frame permutation = make_test_frame(10u, 30u, 20u);
  const struct vos_frame reserved_changed = make_test_frame(20u, 10u, 30u);
  const struct vos_frame bad_multiset = make_test_frame(10u, 20u, 20u);
  struct vos_frame bad_order = permutation;
  bad_order.slots[1].offset = 150u;
  bad_order.slots[2].offset = 50u;

  CHECK_MSG(vos_frame_check_tenant_permutation(&base, &permutation) == VOS_ELASTIC_OK,
            "discretionary permutation accepted");
  CHECK_MSG(vos_frame_check_tenant_permutation(&base, &reserved_changed) ==
                VOS_ELASTIC_ERR_NOT_PERMUTATION,
            "reserved-band permutation refused");
  CHECK_MSG(vos_frame_check_tenant_permutation(&base, &bad_multiset) ==
                VOS_ELASTIC_ERR_NOT_PERMUTATION,
            "non-bijective tenant map refused");
  CHECK_MSG(vos_frame_check_tenant_permutation(&base, &bad_order) ==
                VOS_ELASTIC_ERR_NOT_PERMUTATION,
            "wrong table order must be refused");

  struct vos_elastic_table_exec table;
  CHECK_MSG(vos_elastic_table_init(&table, &base, 0u) == VOS_ELASTIC_OK, "table init");
  CHECK_MSG(vos_elastic_table_stage_swap(&table, &bad_order, 1u, 1) == VOS_ELASTIC_ERR_INVALID,
            "wrong table order must be refused at swap stage");
  CHECK_MSG(vos_elastic_table_stage_swap(&table, &permutation, 1u, 1) == VOS_ELASTIC_OK,
            "stage valid permutation");

  uint8_t swapped = 0u;
  CHECK_MSG(vos_elastic_table_advance(&table, &swapped) == VOS_ELASTIC_OK && swapped == 0u &&
                table.active_frame.slots[1].tenant == 20u && table.rung_index == 0u,
            "swap must not occur mid-frame at slot 1");
  CHECK_MSG(vos_elastic_table_advance(&table, &swapped) == VOS_ELASTIC_OK && swapped == 0u &&
                table.active_frame.slots[2].tenant == 30u,
            "swap must not occur mid-frame at slot 2");
  CHECK_MSG(vos_elastic_table_advance(&table, &swapped) == VOS_ELASTIC_OK && swapped == 1u &&
                table.exec.cursor == 0u && table.exec.frame_index == 1u &&
                table.active_frame.slots[1].tenant == 30u && table.rung_index == 1u,
            "atomic table swap must occur at major-frame boundary");
  const struct vos_frame last = {.major_frame = UINT64_MAX, .slot_count = 1u,
                                 .slots = {{.width = 1u}}};
  struct vos_frame past = last;
  past.slots[0].offset = 1u;
  CHECK_MSG(vos_elastic_table_init(&table, &last, 0u) == VOS_ELASTIC_OK &&
                vos_elastic_table_stage_swap(&table, &past, 1u, 0) == VOS_ELASTIC_OK &&
                vos_elastic_table_advance(&table, &swapped) == VOS_ELASTIC_ERR_CLOCK_HORIZON &&
                !swapped && table.has_pending_swap && table.rung_index == 0u &&
                table.active_frame.slots[0].offset == 0u && table.exec.frame_index == 0u,
            "overflow of replacement release preserves pending swap and cursor");
  CHECK_MSG(vos_elastic_table_init(&table, &past, 0u) == VOS_ELASTIC_OK &&
                vos_elastic_table_stage_swap(&table, &last, 1u, 0) == VOS_ELASTIC_OK &&
                vos_elastic_table_advance(&table, &swapped) == VOS_ELASTIC_OK &&
                swapped && table.exec.frame_index == 1u,
            "last representable replacement release is admitted");
  return 0;
}

static int test_same_label_group_rotation(void)
{
  const struct vos_machine machine = make_test_machine();
  struct vos_same_label_group group = {0};
  group.tenant = 5u;
  group.label = 42u;
  group.count = 3u;
  group.cursor = 0u;
  for (uint32_t i = 0u; i < 3u; ++i) {
    group.members[i].partition_idx = i;
    group.members[i].label = 42u;
    group.members[i].app_id = 1u;
    group.members[i].ctx = make_test_context(i + 1u);
  }
  struct vos_context post = {0};
  struct vos_restore_receipt receipt = {0};
  CHECK_MSG(vos_group_rotate_next(&group, &machine, &post, &receipt) == VOS_ELASTIC_OK &&
                group.cursor == 1u && receipt.vmclear_executed == 0u &&
                post.csr[1] == group.members[0].ctx.csr[1] &&
                post.csr[0] == group.members[1].ctx.csr[0] &&
                post.pending == group.members[1].ctx.pending,
            "same-label rotation must omit vmclear and swap pending/restorable CSRs");

  group.members[2].label = 99u;
  CHECK_MSG(vos_group_rotate_next(&group, &machine, &post, &receipt) == VOS_ELASTIC_ERR_INVALID,
            "cross-label group member must be refused");
  return 0;
}

static struct vos_elastic_decl make_test_decl(void)
{
  struct vos_elastic_decl domain = {0};
  domain.count = 3u;
  domain.weights[0] = 1u;
  domain.weights[1] = 2u;
  domain.weights[2] = 3u;
  domain.requests[0] = 4u;
  domain.requests[1] = 4u;
  domain.requests[2] = 4u;
  domain.app_ids[0] = 10u;
  domain.app_ids[1] = 20u;
  domain.app_ids[2] = 10u;
  domain.focus_weight = 2u;
  domain.focus_request = 4u;
  domain.call_interval = 2u;
  domain.yield_bound = 2u;
  domain.step_cost = 5u;
  domain.width_count = 1u;
  domain.widths[0] = 100u;
  domain.core_count = 1u;
  domain.cores[0] = 0u;
  domain.dormant[0][0] = 1u;
  domain.dormant[1][0] = 1u;
  domain.dormant[2][0] = 0u;
  domain.vmclear_cost = 3u;
  domain.machine = make_test_machine();
  return domain;
}

static int test_eevdf_dispatch_vmclear_boundary_and_leave(void)
{
  const struct vos_elastic_decl domain = make_test_decl();
  CHECK_MSG(vos_elastic_decl_admits(&domain) == VOS_ELASTIC_OK, "decl admits");
  CHECK_MSG(vos_elastic_call_bound(&domain) == 4u && vos_elastic_boundary_need(&domain) == 11u,
            "call_bound=4 and boundary_need=11");

  struct vos_elastic_domain_state state;
  CHECK_MSG(vos_elastic_init_state(&domain, &state, 0u, 0x3u) == VOS_ELASTIC_OK, "init state");
  for (uint32_t i = 0u; i < 3u; ++i) {
    state.contexts[i].arch = make_test_context(i + 1u);
  }
  CHECK_MSG(vos_rat_eq(vos_elastic_sum_competing_lag(&domain, &state), vos_rat_make(0, 1)),
            "fresh zero-sum lag");

  /* Member 2 has no dormant placement on core 0. */
  state.contexts[0].sm.request_cell =
      (struct vos_session_request){.kind = VOS_SREQ_LAUNCH, .member = 2u, .core = 0u};
  CHECK_MSG(vos_elastic_enact_session_request(&domain, &state) == VOS_ELASTIC_ERR_NOT_PLACED &&
                !state.contexts[2].dispatch.active,
            "unplaced launch must refuse");

  CHECK_MSG(vos_rat_eq(state.contexts[1].dispatch.deadline, vos_rat_make(5, 1)),
            "cooperative deadline includes the sink yield bound");
  enum vos_yield_outcome outcome = VOS_YIELD_CONTINUE;
  int32_t next = -1;
  struct vos_context post = {0};
  struct vos_restore_receipt receipt = {0};
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &state, 1, 0u, 100u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_OK &&
                outcome == VOS_YIELD_SWITCHED && next == 1,
            "initial dispatch selects member 1");

  /* Two ticks used of four requested, with at least eleven left. */
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &state, 1, 2u, 100u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_OK &&
                outcome == VOS_YIELD_CONTINUE && state.current == 1,
            "tentative yield continues within request and boundary");

  /* Ten ticks left cannot cover the eleven-tick boundary bound. */
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &state, 1, 2u, 10u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_OK &&
                outcome == VOS_YIELD_SWITCH_REQUESTED && state.current == 1,
            "boundary overrun must request switch");
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &state, 0, 2u, 10u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_ERR_BOUNDARY,
            "boundary overrun must be refused on dispatch step");

  /* The second tentative yield switches from app 20 to app 10 and runs vmclear. */
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &state, 1, 2u, 100u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_OK &&
                outcome == VOS_YIELD_SWITCHED && next == 0,
            "repeated tentative backstop switches to member 0");
  CHECK_MSG(receipt.vmclear_executed == 1u && post.csr[1] == 0u,
            "cross-app switch must execute vmclear");
  CHECK_MSG(vos_rat_eq(vos_elastic_sum_competing_lag(&domain, &state), vos_rat_make(0, 1)),
            "charge preserves zero-sum lag");

  /* Same-app step between member 0 (app 10) and member 2 (app 10) elides vmclear. */
  CHECK_MSG(vos_elastic_context_step(&domain, &state, 0u, 2u, &post, &receipt) == VOS_ELASTIC_OK &&
                receipt.vmclear_executed == 0u && post.csr[1] == state.contexts[0].arch.csr[1],
            "same-app step elides vmclear");

  /* Charging member 1 six ticks gives vtime 2, eligibility (0, 3) and
   * lag (+2, -2). When member 0 leaves, add its lag / remaining weight
   * (2 / 2) to vtime. Member 1 becomes eligible at 3. Without the adjustment,
   * vtime stays at 2 and the selector returns -1. */
  struct vos_elastic_domain_state leave_state;
  CHECK_MSG(vos_elastic_init_state(&domain, &leave_state, 0u, 0x3u) == VOS_ELASTIC_OK, "leave init");
  leave_state.current = 1;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&domain, &leave_state, 0, 6u, 100u,
                                        &outcome, &next, &post, &receipt) ==
                VOS_ELASTIC_OK,
            "charge member 1");
  CHECK_MSG(vos_elastic_published_leave(&domain, &leave_state, 0u) == VOS_ELASTIC_OK,
            "published leave of member 0");
  CHECK_MSG(vos_rat_eq(vos_elastic_sum_competing_lag(&domain, &leave_state), vos_rat_make(0, 1)),
            "published leave must preserve zero-sum lag");
  CHECK_MSG(vos_elastic_select(&domain, &leave_state) == 1,
            "dropped EEVDF leave adjustment causes starvation of eligible member");

  /* The cooperative lag bound includes the separate sink budget. */
  const struct vos_rat bound = vos_elastic_lag_bound(&domain);
  CHECK_MSG(vos_rat_eq(bound, vos_rat_make(10, 1)), "lag bound includes the sink yield bound");
  for (uint32_t i = 0u; i < domain.count; ++i) {
    if (state.contexts[i].dispatch.active && state.contexts[i].dispatch.pending) {
      const struct vos_rat member_lag = vos_rat_abs(vos_elastic_accounting_lag(&domain, &state, i));
      CHECK_MSG(vos_rat_cmp(member_lag, bound) <= 0, "accounting lag within cooperative bound");
    }
  }

  struct vos_elastic_decl focused = domain;
  focused.focus_request = UINT32_MAX;
  const int64_t padded_focus = (int64_t)UINT32_MAX + 6;
  CHECK_MSG(vos_rat_eq(vos_elastic_lag_bound(&focused), vos_rat_make(padded_focus, 1)),
            "lag bound includes the largest focused request without wrapping");
  CHECK_MSG(vos_elastic_init_state(&domain, &state, 0u, 0x3u) == VOS_ELASTIC_OK &&
                vos_elastic_reweight(&domain, &focused, &state, 1u, 1u) == VOS_ELASTIC_OK &&
                vos_rat_eq(state.contexts[1].dispatch.deadline, vos_rat_make(padded_focus, 2)),
            "focused deadline includes the sink and preserves the widened request");
  return 0;
}

static int test_session_accounting(void)
{
  const struct vos_elastic_decl d = make_test_decl();
  struct vos_elastic_domain_state st;
  enum vos_yield_outcome outcome;
  int32_t next = 0;
  CHECK_MSG(vos_elastic_init_state(&d, &st, 0u, 3u) == VOS_ELASTIC_OK, "session init");
  struct vos_session_mgr_fields *sm = &st.contexts[0].sm;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 0u, 0u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_ERR_BOUNDARY && st.current == -1 && next == -1,
            "an idle domain cannot dispatch without a complete boundary budget");
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 0u, 11u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_OK && next == 1, "initial selection at the budget limit");
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 3u, 11u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_OK && next == 0, "serve member 1 before close");
  const struct vos_session_request issued = {
      .kind = VOS_SREQ_CLOSE, .member = 1u, .activation = st.contexts[1].dispatch.activation};
  sm->request_cell = (struct vos_session_request){.kind = VOS_SREQ_LAUNCH, .member = 1u};
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK &&
                vos_rat_eq(vos_elastic_accounting_lag(&d, &st, 1u), vos_rat_make(-1, 1)),
            "a duplicate launch must retain lag");
  sm->request_cell = issued;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK &&
                vos_rat_eq(sm->vtime, vos_rat_make(0, 1)) && vos_elastic_select(&d, &st) == 0,
            "session close must publish the departing lag");
  sm->request_cell = issued;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_ERR_STALE_ACTIVATION &&
                sm->request_cell.kind == VOS_SREQ_NONE, "duplicate close accepted");
  sm->request_cell = (struct vos_session_request){
      .kind = VOS_SREQ_CLOSE, .member = 0u, .activation = st.contexts[0].dispatch.activation};
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK && st.current == -1,
            "closing the current member retires it");
  CHECK_MSG(vos_elastic_init_state(&d, &st, 0u, 3u) == VOS_ELASTIC_OK, "focus init");
  sm->request_cell = (struct vos_session_request){.kind = VOS_SREQ_FOCUS, .member = 0u, .has_focus = 1u};
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK &&
                vos_rat_eq(st.contexts[0].dispatch.deadline, vos_rat_make(5, 1)) &&
                vos_elastic_select(&d, &st) == 0, "focus reweights before the next selection");
  sm->request_cell = (struct vos_session_request){.kind = VOS_SREQ_FOCUS};
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK &&
                vos_rat_eq(st.contexts[0].dispatch.deadline, vos_rat_make(10, 1)) &&
                vos_elastic_select(&d, &st) == 1, "clearing focus restores base deadlines");
  return 0;
}

static int test_close_after_reuse(void)
{
  const struct vos_elastic_decl d = make_test_decl();
  struct vos_elastic_domain_state st;
  CHECK_MSG(vos_elastic_init_state(&d, &st, 0u, 3u) == VOS_ELASTIC_OK, "close init");
  struct vos_session_mgr_fields *sm = &st.contexts[0].sm;
  const struct vos_member_dispatch_fields *df = &st.contexts[1].dispatch;
  const struct vos_session_request old = {
      .kind = VOS_SREQ_CLOSE, .member = 1u, .activation = df->activation};
  sm->request_cell = old;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK, "initial close");
  const struct vos_session_request launch = {.kind = VOS_SREQ_LAUNCH, .member = 1u};
  sm->request_cell = launch;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK &&
                df->activation != 0u && df->activation != old.activation, "relaunch kept identity");
  const struct vos_session_request live = {
      .kind = VOS_SREQ_CLOSE, .member = 1u, .activation = df->activation};
  CHECK_MSG(vos_elastic_published_leave(&d, &st, 1u) == VOS_ELASTIC_OK &&
                vos_elastic_join(&d, &st, 1u) == VOS_ELASTIC_OK &&
                df->activation == live.activation, "scheduling leave changed activation");
  enum vos_yield_outcome outcome;
  int32_t next = -1;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 0u, 11u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_OK && next == 1, "relaunch did not dispatch");
  const uint64_t invalid[] = {old.activation, st.contexts[0].dispatch.activation, 0u};
  for (size_t i = 0u; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    sm->request_cell = old;
    sm->request_cell.activation = invalid[i];
    CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_ERR_STALE_ACTIVATION &&
                  sm->request_cell.kind == VOS_SREQ_NONE && st.current == 1 &&
                  df->active && df->pending && df->activation == live.activation &&
                  vos_rat_eq(sm->vtime, vos_rat_make(0, 1)) && vos_elastic_select(&d, &st) == 1,
              "stale close affected replacement");
  }
  sm->request_cell = live;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_OK && st.current == -1 &&
                !df->active && !df->pending && df->activation == 0u, "live close failed");
  sm->last_activation = UINT64_MAX;
  sm->request_cell = launch;
  CHECK_MSG(vos_elastic_enact_session_request(&d, &st) == VOS_ELASTIC_ERR_ACTIVATION_EXHAUSTED &&
                sm->last_activation == UINT64_MAX && !df->active && !df->pending &&
                df->activation == 0u, "activation counter wrapped");
  return 0;
}

static int test_eevdf_arithmetic(void)
{
  struct vos_elastic_decl d = make_test_decl();
  struct vos_elastic_domain_state st;
  enum vos_yield_outcome outcome;
  int32_t next = -1;
  d.weights[0] = UINT32_C(1) << 31u;
  d.weights[1] = d.weights[0];
  CHECK_MSG(vos_elastic_init_state(&d, &st, 0u, 3u) == VOS_ELASTIC_OK, "wide weights init");
  st.current = 0;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 1u, 100u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_OK && vos_rat_eq(st.contexts[0].sm.vtime, vos_rat_make(1, INT64_C(4294967296))) &&
                vos_rat_eq(vos_elastic_sum_competing_lag(&d, &st), vos_rat_make(0, 1)),
            "total weight above UINT32_MAX advances virtual time exactly");
  d.weights[0] = UINT32_MAX - 1u;
  d.weights[1] = 1u;
  CHECK_MSG(vos_elastic_init_state(&d, &st, 0u, 3u) == VOS_ELASTIC_OK, "coprime weights init");
  st.current = 0;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 1u, 100u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_OK &&
                vos_rat_eq(vos_elastic_accounting_lag(&d, &st, 0u), vos_rat_make(-1, UINT32_MAX)) &&
                vos_rat_eq(vos_elastic_sum_competing_lag(&d, &st), vos_rat_make(0, 1)),
            "lag cancels large coprime denominators before multiplying");
  const struct vos_rat large = vos_rat_make(INT64_MAX, 1);
  CHECK_MSG(vos_rat_add(large, large).den == 0 && vos_rat_mul(large, large).den == 0 &&
                vos_rat_make(INT64_MIN, -1).den == 0 && vos_rat_make(1, INT64_MIN).den == 0,
            "unrepresentable rational arithmetic is refused");
  st.contexts[0].sm.vtime = large;
  CHECK_MSG(vos_elastic_invoke_pc_yield(&d, &st, 0, 1u, 100u, &outcome, &next, 0, 0) ==
                VOS_ELASTIC_ERR_ARITHMETIC && vos_rat_eq(st.contexts[0].sm.vtime, large) &&
                vos_rat_eq(st.contexts[1].dispatch.eligible, vos_rat_make(0, 1)),
            "arithmetic failure preserves accounting state");
  return 0;
}

static int run_eevdf_trace(void)
{
  /* Replay the exact 3-member cooperative trace and emit rational state lines. */
  struct vos_elastic_decl domain = make_test_decl();
  domain.weights[0] = 1u;
  domain.weights[1] = 9u;
  domain.weights[2] = 90u;
  domain.requests[0] = 4u;
  domain.requests[1] = 1u;
  domain.requests[2] = 4u;
  domain.app_ids[0] = 0u;
  domain.app_ids[1] = 1u;
  domain.app_ids[2] = 2u;

  struct vos_elastic_domain_state state;
  if (vos_elastic_init_state(&domain, &state, 0u, 0x7u) != VOS_ELASTIC_OK) {
    return 2;
  }
  const uint32_t steps[6] = {9u, 1u, 1u, 6u, 6u, 6u};
  for (uint32_t k = 0u; k < 6u; ++k) {
    enum vos_yield_outcome outcome = VOS_YIELD_CONTINUE;
    int32_t next = -1;
    struct vos_context post = {0};
    struct vos_restore_receipt receipt = {0};
    if (state.current < 0) {
      if (vos_elastic_invoke_pc_yield(&domain, &state, 0, 0u, 100u,
                                      &outcome, &next, &post, &receipt) !=
          VOS_ELASTIC_OK) {
        return 2;
      }
    }
    const uint32_t current = (uint32_t)state.current;
    if (vos_elastic_invoke_pc_yield(&domain, &state, 0, steps[k], 100u,
                                    &outcome, &next, &post, &receipt) !=
        VOS_ELASTIC_OK) {
      return 2;
    }
    const struct vos_rat sum = vos_elastic_sum_competing_lag(&domain, &state);
    const struct vos_rat lag0 = vos_elastic_accounting_lag(&domain, &state, 0u);
    const struct vos_rat lag1 = vos_elastic_accounting_lag(&domain, &state, 1u);
    const struct vos_rat lag2 = vos_elastic_accounting_lag(&domain, &state, 2u);
    printf("STEP %u cur=%u next=%d vmclear=%u v=%lld/%lld sum=%lld/%lld l0=%lld/%lld l1=%lld/%lld l2=%lld/%lld\n",
           k, current, next, (unsigned)receipt.vmclear_executed,
           (long long)state.contexts[0].sm.vtime.num, (long long)state.contexts[0].sm.vtime.den,
           (long long)sum.num, (long long)sum.den,
           (long long)lag0.num, (long long)lag0.den,
           (long long)lag1.num, (long long)lag1.den,
           (long long)lag2.num, (long long)lag2.den);
  }
  return 0;
}

int main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--eevdf-trace") == 0) {
    return run_eevdf_trace();
  }
  if (test_general_csr_restore_and_static_elision() != 0 ||
      test_table_permutation_and_boundary_swap() != 0 ||
      test_same_label_group_rotation() != 0 ||
      test_eevdf_dispatch_vmclear_boundary_and_leave() != 0 ||
      test_session_accounting() != 0 || test_close_after_reuse() != 0 || test_eevdf_arithmetic() != 0) {
    return 1;
  }
  printf("ok elastic_exec %u checks\n", g_checks);
  return 0;
}
