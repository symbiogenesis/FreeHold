// SPDX-License-Identifier: Apache-2.0
#include "vos_elastic_exec.h"

/* Tenant permutation (R-11-023) and atomic boundary swap (R-11-024). */

enum vos_elastic_status vos_frame_check_tenant_permutation(const struct vos_frame *base_frame,
                                                           const struct vos_frame *perm_frame)
{
  if (base_frame == 0 || perm_frame == 0) {
    return VOS_ELASTIC_ERR_INVALID;
  }
  if (vos_frame_validate(base_frame) != VOS_OK || vos_frame_validate(perm_frame) != VOS_OK) {
    return VOS_ELASTIC_ERR_NOT_PERMUTATION;
  }
  if (base_frame->major_frame != perm_frame->major_frame ||
      base_frame->phase_offset != perm_frame->phase_offset ||
      base_frame->reserved_count != perm_frame->reserved_count ||
      base_frame->slot_count != perm_frame->slot_count) {
    return VOS_ELASTIC_ERR_NOT_PERMUTATION;
  }
  for (uint32_t i = 0u; i < base_frame->slot_count; ++i) {
    const struct vos_slot *a = &base_frame->slots[i];
    const struct vos_slot *b = &perm_frame->slots[i];
    if (a->width != b->width || a->offset != b->offset ||
        a->bound != b->bound || a->period != b->period) {
      return VOS_ELASTIC_ERR_NOT_PERMUTATION;
    }
    if (i < base_frame->reserved_count && a->tenant != b->tenant) {
      return VOS_ELASTIC_ERR_NOT_PERMUTATION;
    }
  }
  uint8_t matched[VOS_MAX_SLOTS] = {0};
  for (uint32_t i = base_frame->reserved_count; i < base_frame->slot_count; ++i) {
    const uint32_t t = base_frame->slots[i].tenant;
    int found = 0;
    for (uint32_t j = perm_frame->reserved_count; j < perm_frame->slot_count; ++j) {
      if (!matched[j] && perm_frame->slots[j].tenant == t) {
        matched[j] = 1u;
        found = 1;
        break;
      }
    }
    if (!found) {
      return VOS_ELASTIC_ERR_NOT_PERMUTATION;
    }
  }
  return VOS_ELASTIC_OK;
}

enum vos_elastic_status vos_elastic_table_init(struct vos_elastic_table_exec *te,
                                               const struct vos_frame *initial_frame,
                                               uint32_t initial_rung)
{
  if (te == 0 || initial_frame == 0 || vos_frame_validate(initial_frame) != VOS_OK) {
    return VOS_ELASTIC_ERR_INVALID;
  }
  te->active_frame = *initial_frame;
  te->pending_frame = (struct vos_frame){0};
  vos_exec_start(&te->exec);
  te->rung_index = initial_rung;
  te->pending_rung_index = initial_rung;
  te->has_pending_swap = 0u;
  te->initialized = 1u;
  return VOS_ELASTIC_OK;
}

enum vos_elastic_status vos_elastic_table_stage_swap(struct vos_elastic_table_exec *te,
                                                     const struct vos_frame *next_frame,
                                                     uint32_t next_rung,
                                                     int require_permutation)
{
  if (te == 0 || !te->initialized || next_frame == 0) {
    return VOS_ELASTIC_ERR_INVALID;
  }
  if (vos_frame_validate(next_frame) != VOS_OK) {
    return VOS_ELASTIC_ERR_INVALID;
  }
  if (require_permutation &&
      vos_frame_check_tenant_permutation(&te->active_frame, next_frame) != VOS_ELASTIC_OK) {
    return VOS_ELASTIC_ERR_NOT_PERMUTATION;
  }
  te->pending_frame = *next_frame;
  te->pending_rung_index = next_rung;
  te->has_pending_swap = 1u;
  return VOS_ELASTIC_OK;
}

enum vos_elastic_status vos_elastic_table_advance(struct vos_elastic_table_exec *te,
                                                  uint8_t *out_swapped)
{
  if (te == 0 || !te->initialized || out_swapped == 0) {
    return VOS_ELASTIC_ERR_INVALID;
  }
  *out_swapped = 0u;
  if (te->has_pending_swap && te->exec.cursor + 1u == te->active_frame.slot_count) {
    /* A replacement can change the first offset. Check the two releases
     * against the frames that actually supply them before publishing either. */
    uint64_t release;
    if (!vos_exec_release(&te->active_frame, &te->exec, &release) ||
        te->exec.frame_index == UINT64_MAX) {
      return VOS_ELASTIC_ERR_CLOCK_HORIZON;
    }
    const struct vos_exec next = {.frame_index = te->exec.frame_index + 1u, .cursor = 0u};
    if (!vos_exec_release(&te->pending_frame, &next, &release)) {
      return VOS_ELASTIC_ERR_CLOCK_HORIZON;
    }
    te->exec = next;
    te->active_frame = te->pending_frame;
    te->rung_index = te->pending_rung_index;
    te->has_pending_swap = 0u;
    *out_swapped = 1u;
  } else if (!vos_exec_advance(&te->active_frame, &te->exec)) {
    return VOS_ELASTIC_ERR_CLOCK_HORIZON;
  }
  return VOS_ELASTIC_OK;
}
