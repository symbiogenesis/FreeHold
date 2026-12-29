// SPDX-License-Identifier: Apache-2.0
#include "vos_pool_readers.h"

_Static_assert(VOS_POOL_MAX_READERS > 0 &&
               VOS_POOL_MAX_READERS <= UINT32_MAX - VOS_POOL_MAX_SLOTS,
               "reader IDs must fit above the register holder range");

enum vos_pool_status vos_pool_borrow(struct vos_pool_readers *readers,
                                      const struct vos_pool_grant *grant, uint32_t holder,
                                      struct vos_pool_receipt *receipt)
{
  if (readers == 0 || receipt == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  struct vos_pool *const pool = readers->pool;
  const enum vos_pool_status live = vos_pool_grant_live(pool, grant, 0);
  if (live != VOS_POOL_OK) {
    return live;
  }
  if (pool->parent != 0 || pool->slots[grant->slot].has_child) {
    return VOS_POOL_ERR_HEAP_OWNED;
  }
  if (readers->serial == UINT64_MAX) {
    return VOS_POOL_ERR_SERIAL_EXHAUSTED;
  }
  for (uint32_t i = 0u; i < VOS_POOL_MAX_READERS; ++i) {
    if (readers->loans[i].serial == 0u) {
      const enum vos_pool_status saved = vos_pool_add_holder(
          pool, VOS_POOL_MAX_SLOTS + i, VOS_HOLDER_SAVED_CTX, grant->base, grant->length);
      if (saved != VOS_POOL_OK) {
        return saved;
      }
      ++readers->serial;
      readers->loans[i] = (struct vos_pool_loan){readers->serial, holder, grant->slot};
      *receipt = (struct vos_pool_receipt){pool->issuer_id, readers->serial, i};
      return VOS_POOL_OK;
    }
  }
  return VOS_POOL_ERR_CAPACITY;
}

enum vos_pool_status vos_pool_close_reader(struct vos_pool_readers *readers, uint32_t holder,
                                           const struct vos_pool_receipt *receipt)
{
  if (readers == 0 || readers->pool == 0 || receipt == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  if (receipt->issuer != readers->pool->issuer_id || receipt->index >= VOS_POOL_MAX_READERS) {
    return VOS_POOL_ERR_STALE_OR_FOREIGN;
  }
  struct vos_pool_loan *const loan = &readers->loans[receipt->index];
  if (loan->serial == 0u || loan->serial != receipt->serial || loan->holder != holder) {
    return VOS_POOL_ERR_STALE_OR_FOREIGN;
  }
  const enum vos_pool_status cleared = vos_pool_clear_holder(
      readers->pool, VOS_POOL_MAX_SLOTS + receipt->index);
  if (cleared == VOS_POOL_OK) {
    *loan = (struct vos_pool_loan){0};
  }
  return cleared;
}

enum vos_pool_status vos_pool_client_write(struct vos_pool_readers *readers,
                                           const struct vos_pool_grant *grant,
                                           uint64_t offset, uint8_t value)
{
  if (readers == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status live = vos_pool_grant_live(readers->pool, grant, 0);
  if (live != VOS_POOL_OK) {
    return live;
  }
  for (uint32_t i = 0u; i < VOS_POOL_MAX_READERS; ++i) {
    const struct vos_pool_loan *const loan = &readers->loans[i];
    if (loan->serial != 0u && loan->slot == grant->slot) {
      return VOS_POOL_ERR_HOLDER_ACTIVE;
    }
  }
  return vos_pool_write(readers->pool, grant, offset, value);
}
