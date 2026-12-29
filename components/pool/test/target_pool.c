// SPDX-License-Identifier: Apache-2.0
/* This unit exercises the unbound service. The observer rejects entry to
 * any of these refusing kernel imports. */
#define VOS_POOL_TARGET 1
#include "../src/elastic_pool.c"

uint64_t vos_kernel_retirement_mask(struct vos_kernel_effect_state *state, uint32_t members)
{
  return 0u;
}

int vos_kernel_publication(struct vos_kernel_effect_state *state, uint64_t epoch,
                           uint64_t mask, uint64_t observed)
{
  return 0;
}

int vos_kernel_retire(struct vos_kernel_effect_state *state, uint32_t members,
                      struct vos_completion *completion)
{
  return 0;
}

int vos_semantic_completion(const struct vos_completion *completion)
{
  return 0;
}

_Static_assert(sizeof(struct vos_pool) <= 16384u, "pool grant");
_Static_assert(sizeof(struct vos_pool_grant) == 48u, "grant layout");

int pool_history(struct vos_pool *pool, uint8_t *backing,
                 struct vos_pool_grant *grants, uint64_t *history)
{
  struct vos_pool_plan plan = {0};
  plan.base = 4096u;
  plan.span = 256u;
  plan.island = 3u;
  plan.class_count = 1u;
  plan.classes[0].length = 256u;
  plan.classes[0].alignment = 256u;
  plan.slot_count = 1u;
  plan.slots[0].base = 4096u;
  plan.quarantine_allowance = 256u;
  struct vos_pool_grant *old = &grants[0];
  struct vos_pool_grant *fresh = &grants[1];
  uint8_t value = 0xffu;

  history[0] = vos_pool_init(pool, &plan, backing, 256u, 19u);
  history[1] = vos_pool_alloc(pool, 7u, 0u, 2u, old);
  history[2] = vos_pool_alloc_narrowed(pool, 7u, 0u, 3u, 129u, old);
  history[3] = old->length;
  history[4] = old->serial;
  history[5] = old->generation;
  history[6] = vos_pool_write(pool, old, 132u, 0xbdu);
  history[7] = vos_pool_write(pool, old, 131u, 0x52u);
  history[8] = vos_pool_release(pool, old);
  history[9] = pool->slots[0].phase;
  history[10] = vos_pool_barrier(pool);
  history[11] = vos_pool_add_holder(pool, 11u, VOS_HOLDER_SAVED_CTX, 4227u, 1u);
  history[12] = vos_pool_clear_registers(pool, 0u);
  history[13] = vos_pool_barrier(pool);
  history[14] = vos_pool_add_holder(pool, 12u, VOS_HOLDER_STORED_CELL, 4351u, 1u);
  history[15] = vos_pool_clear_holder(pool, 11u);
  history[16] = vos_pool_barrier(pool);
  history[17] = vos_pool_alloc(pool, 7u, 0u, 3u, fresh);
  history[18] = vos_pool_sweep_begin(pool);
  history[19] = vos_pool_clear_holder(pool, 12u);
  history[20] = vos_pool_barrier(pool);
  history[21] = pool->slots[0].phase;
  history[22] = vos_pool_alloc(pool, 7u, 0u, 3u, fresh);
  history[23] = vos_pool_sweep_begin(pool);
  history[24] = pool->slots[0].phase;
  history[25] = vos_pool_alloc(pool, 7u, 0u, 3u, fresh);
  history[26] = vos_pool_sweep_end(pool);
  history[27] = pool->slots[0].phase;
  history[28] = vos_pool_alloc_narrowed(pool, 7u, 0u, 3u, 129u, fresh);
  history[29] = fresh->length;
  history[30] = fresh->serial;
  history[31] = fresh->generation;
  history[32] = vos_pool_read(pool, fresh, 131u, &value);
  history[33] = value;
  history[34] = vos_pool_write(pool, fresh, 131u, 0xa6u);
  history[35] = vos_pool_release(pool, old);
  history[36] = vos_pool_write(pool, old, 131u, 0xcdu);
  history[37] = vos_pool_read(pool, old, 131u, &value);
  history[38] = vos_pool_read(pool, fresh, 131u, &value);
  history[39] = value;
  history[40] = pool->slots[0].phase;
  history[41] = pool->epoch;
  history[42] = vos_pool_grant_live(pool, fresh, 0);
  struct vos_pool_grant altered = *fresh;
  altered.serial = old->serial;
  history[43] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.generation = old->generation;
  history[44] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.holder = 8u;
  history[45] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.issuer_id = 20u;
  history[46] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.slot = 1u;
  history[47] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.length = 256u;
  history[48] = vos_pool_release(pool, &altered);
  altered = *fresh;
  altered.base = 4352u;
  history[49] = vos_pool_release(pool, &altered);
  history[50] = vos_pool_read(pool, fresh, 131u, &value);
  history[51] = value;
  history[52] = pool->epoch;
  history[53] = pool->slots[0].phase;
  return 0;
}

#ifdef VOS_HOST_MODEL
#include <stdio.h>
#include <string.h>

int main(void)
{
  struct vos_pool pool = {0};
  struct vos_pool_grant grants[2] = {0};
  uint8_t backing[256];
  uint64_t history[54] = {0};
  memset(backing, 0xadu, sizeof(backing));
  return pool_history(&pool, backing, grants, history) ||
         fwrite(history, sizeof(history), 1u, stdout) != 1u ||
         fwrite(grants, sizeof(grants), 1u, stdout) != 1u ||
         fwrite(backing, sizeof(backing), 1u, stdout) != 1u;
}
#endif
