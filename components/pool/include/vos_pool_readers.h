// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_POOL_READERS_H
#define VOS_POOL_READERS_H

#include "vos_elastic_pool.h"

/* The [serialized client](../native-readers.md) initializes one table with
 * .pool set and all other fields zero. It reserves holder IDs starting at
 * VOS_POOL_MAX_SLOTS and must route writes through this interface. */
#ifndef VOS_POOL_MAX_READERS
#define VOS_POOL_MAX_READERS VOS_POOL_MAX_HOLDERS
#endif

struct vos_pool_receipt {
  uint64_t issuer;
  uint64_t serial;
  uint32_t index;
};

struct vos_pool_loan {
  uint64_t serial;
  uint32_t holder;
  uint32_t slot;
};

struct vos_pool_readers {
  struct vos_pool *pool;
  uint64_t serial;
  struct vos_pool_loan loans[VOS_POOL_MAX_READERS];
};

enum vos_pool_status vos_pool_borrow(struct vos_pool_readers *readers,
                                      const struct vos_pool_grant *grant, uint32_t holder,
                                      struct vos_pool_receipt *receipt);
enum vos_pool_status vos_pool_close_reader(struct vos_pool_readers *readers, uint32_t holder,
                                           const struct vos_pool_receipt *receipt);
enum vos_pool_status vos_pool_client_write(struct vos_pool_readers *readers,
                                           const struct vos_pool_grant *grant,
                                           uint64_t offset, uint8_t value);

#endif
