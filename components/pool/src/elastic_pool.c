// SPDX-License-Identifier: Apache-2.0
/*
 * Original GC-free C17 elastic pool service and default member heap library
 * (Q34c-ii-a), authored against [ElasticPool.v](../../../proofs/ElasticPool.v)
 * and [elastic_pool.py](../../../tools/vos/elastic_pool.py).
 */
#include "vos_elastic_pool.h"

#ifdef VOS_POOL_TEST_TRACE
#include "pool_trace.h"
#define POOL_TRACE(...) vos_pool_fixture_record(__VA_ARGS__)
#else
#define POOL_TRACE(...) ((void)0)
#endif

#ifndef VOS_POOL_TARGET
const struct vos_pool_size_class vos_pool_std_classes[VOS_POOL_STD_CLASS_COUNT] = {
  {16u, 16u, 1u},
  {32u, 32u, 1u},
  {64u, 64u, 1u},
  {128u, 128u, 2u},
  {256u, 256u, 4u},
  {512u, 512u, 8u},
  {1024u, 1024u, 16u},
  {2048u, 2048u, 32u},
  {4096u, 4096u, 64u},
  {8192u, 8192u, 128u},
  {16384u, 16384u, 256u},
  {32768u, 32768u, 512u},
  {65536u, 65536u, 1024u}
};
#endif

static int extents_overlap(uint64_t left_base, uint64_t left_len,
                           uint64_t right_base, uint64_t right_len)
{
  if (left_len == 0u || right_len == 0u) {
    return 0;
  }
  if (left_base < right_base) {
    return (right_base - left_base) < left_len;
  }
  return (left_base - right_base) < right_len;
}

static int revocation_granules_disjoint(uint64_t left_base, uint64_t left_len,
                                        uint64_t right_base, uint64_t right_len)
{
  const uint64_t left_start = left_base / VOS_POOL_REV_GRANULE;
  const uint64_t left_end = ((left_base + left_len - 1u) / VOS_POOL_REV_GRANULE) + 1u;
  const uint64_t right_start = right_base / VOS_POOL_REV_GRANULE;
  const uint64_t right_end = ((right_base + right_len - 1u) / VOS_POOL_REV_GRANULE) + 1u;
  return left_end <= right_start || right_end <= left_start;
}

static void zero_bytes(uint8_t *dst, uint64_t len)
{
  for (uint64_t i = 0u; i < len; ++i) {
    dst[i] = 0u;
  }
}

static int matches_live_slot(const struct vos_pool *pool, const struct vos_pool_grant *grant)
{
  if (grant->issuer_id != pool->issuer_id || grant->slot >= pool->plan.slot_count) {
    return 0;
  }
  const struct vos_pool_slot *slot = &pool->slots[grant->slot];
  return slot->phase == VOS_SLOT_LIVE && slot->grant.holder == grant->holder &&
         slot->grant.slot == grant->slot && slot->grant.base == grant->base &&
         slot->grant.length == grant->length && slot->grant.serial == grant->serial &&
         slot->grant.generation == grant->generation &&
         slot->grant.issuer_id == grant->issuer_id;
}

static enum vos_pool_status check_parent_chain(const struct vos_pool *pool)
{
  const struct vos_pool *current = pool;
  for (uint32_t depth = 0u; depth < VOS_POOL_MAX_SLOTS; ++depth) {
    if (current->parent == 0) {
      return VOS_POOL_OK;
    }
    if (!matches_live_slot(current->parent, &current->parent_grant)) {
      return VOS_POOL_ERR_PARENT_DEAD;
    }
    current = current->parent;
  }
  return VOS_POOL_ERR_PARENT_DEAD;
}

uint64_t vos_pool_representable_granule(uint64_t length)
{
  if (length < 128u) {
    return 1u;
  }
  uint64_t granule = 1u;
  for (uint32_t bit = 0u; bit < 57u; ++bit) {
    if (granule > (UINT64_MAX / 128u)) {
      break;
    }
    if ((128u * granule) <= length) {
      granule *= 2u;
    } else {
      break;
    }
  }
  return granule;
}

int vos_pool_size_class_exact(const struct vos_pool_size_class *size_class)
{
  if (size_class == 0 || size_class->length == 0u || size_class->alignment == 0u) {
    return 0;
  }
  const uint64_t granule = vos_pool_representable_granule(size_class->length);
  if (size_class->granule != 0u && size_class->granule != granule) {
    return 0;
  }
  return (size_class->length % granule) == 0u && (size_class->alignment % granule) == 0u;
}

uint64_t vos_pool_narrow_length(const struct vos_pool_size_class *size_class,
                                uint64_t requested_len)
{
  if (size_class == 0 || requested_len == 0u || requested_len > size_class->length ||
      size_class->granule == 0u) {
    return 0u;
  }
  const uint64_t granule = size_class->granule;
  const uint64_t remainder = requested_len % granule;
  if (remainder == 0u) {
    return requested_len;
  }
  if (requested_len > UINT64_MAX - (granule - remainder)) {
    return 0u;
  }
  const uint64_t rounded = requested_len + (granule - remainder);
  if (rounded > size_class->length) {
    return 0u;
  }
  return rounded;
}

static int revocable_interval_ok(const struct vos_pool_interval *interval)
{
  if (interval == 0 || interval->span == 0u || interval->base > UINT64_MAX - interval->span) {
    return 0;
  }
  return (interval->base % VOS_POOL_ROT_UNION_ALIGN) == 0u &&
         ((interval->base + interval->span) % VOS_POOL_ROT_UNION_ALIGN) == 0u;
}

enum vos_pool_status vos_pool_plan_validate(const struct vos_pool_plan *plan)
{
  if (plan == 0 || plan->span == 0u || plan->base > UINT64_MAX - plan->span ||
      plan->class_count == 0u || plan->class_count > VOS_POOL_MAX_CLASSES ||
      plan->slot_count == 0u || plan->slot_count > VOS_POOL_MAX_SLOTS ||
      plan->revocable_count > VOS_POOL_MAX_REV_INTERVALS) {
    return VOS_POOL_ERR_SHAPE;
  }
  for (uint32_t i = 0u; i < plan->class_count; ++i) {
    if (!vos_pool_size_class_exact(&plan->classes[i])) {
      return VOS_POOL_ERR_INEXACT_CLASS;
    }
  }
  if (plan->revocable_count > 0u) {
    int contained = 0;
    for (uint32_t i = 0u; i < plan->revocable_count; ++i) {
      const struct vos_pool_interval *interval = &plan->revocable[i];
      if (revocable_interval_ok(interval) && interval->base <= plan->base &&
          (plan->base + plan->span) <= (interval->base + interval->span)) {
        contained = 1;
        break;
      }
    }
    if (!contained) {
      return VOS_POOL_ERR_REVOCABLE_UNION;
    }
  }
  uint64_t total_len = 0u;
  const uint64_t arena_top = plan->base + plan->span;
  for (uint32_t i = 0u; i < plan->slot_count; ++i) {
    const struct vos_pool_slot_layout *slot = &plan->slots[i];
    if (slot->cls >= plan->class_count) {
      return VOS_POOL_ERR_SHAPE;
    }
    const struct vos_pool_size_class *size_class = &plan->classes[slot->cls];
    if (slot->base > UINT64_MAX - size_class->length) {
      return VOS_POOL_ERR_OUTSIDE_ARENA;
    }
    const uint64_t slot_top = slot->base + size_class->length;
    if ((slot->base % size_class->alignment) != 0u) {
      return VOS_POOL_ERR_UNALIGNED;
    }
    if (slot->base < plan->base || slot_top > arena_top) {
      return VOS_POOL_ERR_OUTSIDE_ARENA;
    }
    if (total_len > UINT64_MAX - size_class->length) {
      return VOS_POOL_ERR_ALLOWANCE;
    }
    total_len += size_class->length;
  }
  if (plan->quarantine_allowance < total_len) {
    return VOS_POOL_ERR_ALLOWANCE;
  }
  for (uint32_t i = 0u; i < plan->slot_count; ++i) {
    const uint64_t left_base = plan->slots[i].base;
    const uint64_t left_len = plan->classes[plan->slots[i].cls].length;
    for (uint32_t j = i + 1u; j < plan->slot_count; ++j) {
      const uint64_t right_base = plan->slots[j].base;
      const uint64_t right_len = plan->classes[plan->slots[j].cls].length;
      if (extents_overlap(left_base, left_len, right_base, right_len)) {
        return VOS_POOL_ERR_OVERLAP;
      }
      if (!revocation_granules_disjoint(left_base, left_len, right_base, right_len)) {
        return VOS_POOL_ERR_SHARED_GRANULE;
      }
    }
  }
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_init(struct vos_pool *pool, const struct vos_pool_plan *plan,
                                   uint8_t *backing, uint64_t backing_len, uint64_t issuer_id)
{
  if (pool == 0 || plan == 0 || backing == 0 || issuer_id == 0u) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status plan_status = vos_pool_plan_validate(plan);
  if (plan_status != VOS_POOL_OK) {
    return plan_status;
  }
  if (backing_len < plan->span) {
    return VOS_POOL_ERR_SHAPE;
  }
  pool->plan = *plan;
  for (uint32_t i = 0u; i < pool->plan.class_count; ++i) {
    if (pool->plan.classes[i].granule == 0u) {
      pool->plan.classes[i].granule =
          vos_pool_representable_granule(pool->plan.classes[i].length);
    }
  }
  pool->backing = backing;
  pool->backing_len = backing_len;
  pool->sweep_active = 0u;
  pool->serial = 0u;
  pool->epoch = 0u;
  pool->issuer_id = issuer_id;
  pool->holder_count = 0u;
  pool->parent = 0;
  pool->parent_grant = (struct vos_pool_grant){0};
  pool->effects = 0;
  pool->effect_members = 0u;
  for (uint32_t i = 0u; i < VOS_POOL_MAX_SLOTS; ++i) {
    pool->slots[i] = (struct vos_pool_slot){0};
  }
  for (uint32_t i = 0u; i < VOS_POOL_MAX_HOLDERS; ++i) {
    pool->holders[i] = (struct vos_pool_holder){0};
  }
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_bind_effects(struct vos_pool *pool,
                                           struct vos_kernel_effect_state *effects,
                                           uint32_t members)
{
  if (pool == 0 || effects == 0 || !effects->bound || members == 0u ||
      members != effects->manifest.restart_members) {
    return VOS_POOL_ERR_INVALID;
  }
  pool->effects = effects;
  pool->effect_members = members;
  pool->epoch = effects->epoch;
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_grant_live(const struct vos_pool *pool,
                                         const struct vos_pool_grant *grant,
                                         uint32_t *out_slot_index)
{
  if (pool == 0 || grant == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  if (!matches_live_slot(pool, grant)) {
    return VOS_POOL_ERR_STALE_OR_FOREIGN;
  }
  if (out_slot_index != 0) {
    *out_slot_index = grant->slot;
  }
  return VOS_POOL_OK;
}

static enum vos_pool_status allocate_slot(struct vos_pool *pool, uint32_t holder,
                                          uint32_t class_index, uint32_t launch_island,
                                          uint64_t requested_len, int narrow_to_request,
                                          struct vos_pool_grant *out_grant)
{
  if (pool == 0 || out_grant == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  if (launch_island != pool->plan.island) {
    return VOS_POOL_ERR_FOREIGN_ISLAND;
  }
  if (class_index >= pool->plan.class_count) {
    return VOS_POOL_ERR_SHAPE;
  }
  const struct vos_pool_size_class *size_class = &pool->plan.classes[class_index];
  uint64_t grant_len = size_class->length;
  if (narrow_to_request) {
    grant_len = vos_pool_narrow_length(size_class, requested_len);
    if (grant_len == 0u) {
      return VOS_POOL_ERR_OUT_OF_RANGE;
    }
  }
  for (uint32_t i = 0u; i < pool->plan.slot_count; ++i) {
    if (pool->plan.slots[i].cls == class_index && pool->slots[i].phase == VOS_SLOT_FREE) {
      if (pool->serial == UINT64_MAX || pool->slots[i].generation == UINT64_MAX) {
        return VOS_POOL_ERR_SERIAL_EXHAUSTED;
      }
      const uint64_t base = pool->plan.slots[i].base;
      const uint64_t offset = base - pool->plan.base;
      zero_bytes(pool->backing + offset, size_class->length);
      ++pool->serial;
      ++pool->slots[i].generation;
      const struct vos_pool_grant grant = {
        .holder = holder,
        .slot = i,
        .base = base,
        .length = grant_len,
        .serial = pool->serial,
        .generation = pool->slots[i].generation,
        .issuer_id = pool->issuer_id
      };
      pool->slots[i].phase = VOS_SLOT_LIVE;
      pool->slots[i].grant = grant;
      pool->slots[i].in_sweep = 0u;
      pool->slots[i].has_child = 0u;
      pool->slots[i].zeroed = 1u;
      POOL_TRACE(pool, VOS_PEV_ZERO, base, size_class->length, 0u, 0u, 0u);
      POOL_TRACE(pool, VOS_PEV_GRANT, holder, class_index, base, base, grant_len);
      *out_grant = grant;
      return VOS_POOL_OK;
    }
  }
  return VOS_POOL_ERR_EXHAUSTED;
}

enum vos_pool_status vos_pool_alloc(struct vos_pool *pool, uint32_t holder, uint32_t class_index,
                                    uint32_t launch_island, struct vos_pool_grant *out_grant)
{
  return allocate_slot(pool, holder, class_index, launch_island, 0u, 0, out_grant);
}

enum vos_pool_status vos_pool_alloc_narrowed(struct vos_pool *pool, uint32_t holder,
                                             uint32_t class_index, uint32_t launch_island,
                                             uint64_t requested_len,
                                             struct vos_pool_grant *out_grant)
{
  return allocate_slot(pool, holder, class_index, launch_island, requested_len, 1, out_grant);
}

enum vos_pool_status vos_pool_write(struct vos_pool *pool, const struct vos_pool_grant *grant,
                                    uint64_t offset, uint8_t value)
{
  uint32_t slot_index = 0u;
  const enum vos_pool_status grant_status = vos_pool_grant_live(pool, grant, &slot_index);
  if (grant_status != VOS_POOL_OK) {
    return grant_status;
  }
  if (pool->slots[slot_index].has_child) {
    return VOS_POOL_ERR_HEAP_OWNED;
  }
  if (offset >= grant->length) {
    return VOS_POOL_ERR_OUT_OF_RANGE;
  }
  const uint64_t backing_offset = (grant->base - pool->plan.base) + offset;
  pool->backing[backing_offset] = value;
  pool->slots[slot_index].zeroed = 0u;
  POOL_TRACE(pool, VOS_PEV_WRITE, grant->base + offset, value, 0u, 0u, 0u);
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_read(const struct vos_pool *pool, const struct vos_pool_grant *grant,
                                   uint64_t offset, uint8_t *out_value)
{
  if (out_value == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  uint32_t slot_index = 0u;
  const enum vos_pool_status grant_status = vos_pool_grant_live(pool, grant, &slot_index);
  if (grant_status != VOS_POOL_OK) {
    return grant_status;
  }
  if (offset >= grant->length) {
    return VOS_POOL_ERR_OUT_OF_RANGE;
  }
  const uint64_t backing_offset = (grant->base - pool->plan.base) + offset;
  *out_value = pool->backing[backing_offset];
  return VOS_POOL_OK;
}

static enum vos_pool_status insert_holder(struct vos_pool *pool, uint32_t id,
                                          enum vos_holder_kind kind, uint64_t cap_base,
                                          uint64_t cap_length)
{
  uint32_t vacant = pool->holder_count;
  for (uint32_t i = 0u; i < pool->holder_count; ++i) {
    struct vos_pool_holder *entry = &pool->holders[i];
    if (!entry->active) {
      if (vacant == pool->holder_count) {
        vacant = i;
      }
    } else if (entry->id == id) {
      entry->kind = kind;
      entry->cap_base = cap_base;
      entry->cap_length = cap_length;
      return VOS_POOL_OK;
    }
  }
  if (vacant >= VOS_POOL_MAX_HOLDERS) {
    return VOS_POOL_ERR_CAPACITY;
  }
  if (vacant == pool->holder_count) {
    ++pool->holder_count;
  }
  pool->holders[vacant] = (struct vos_pool_holder){
    .id = id,
    .kind = kind,
    .active = 1u,
    .cap_base = cap_base,
    .cap_length = cap_length
  };
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_release(struct vos_pool *pool, const struct vos_pool_grant *grant)
{
  uint32_t slot_index = 0u;
  const enum vos_pool_status grant_status = vos_pool_grant_live(pool, grant, &slot_index);
  if (grant_status != VOS_POOL_OK) {
    return grant_status;
  }
  if (pool->epoch == UINT64_MAX) {
    return VOS_POOL_ERR_EPOCH_EXHAUSTED;
  }
  const uint32_t class_index = pool->plan.slots[slot_index].cls;
  const uint64_t slot_len = pool->plan.classes[class_index].length;
  const enum vos_pool_status holder_status =
      insert_holder(pool, slot_index, VOS_HOLDER_REG, grant->base, slot_len);
  if (holder_status != VOS_POOL_OK) {
    return holder_status;
  }
  ++pool->epoch;
  pool->slots[slot_index].phase = VOS_SLOT_PENDING;
  POOL_TRACE(pool, VOS_PEV_RELEASE, grant->base, class_index, 0u, 0u, 0u);
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_add_holder(struct vos_pool *pool, uint32_t id,
                                         enum vos_holder_kind kind, uint64_t cap_base,
                                         uint64_t cap_length)
{
  if (pool == 0 || cap_length == 0u || cap_base > UINT64_MAX - cap_length) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  return insert_holder(pool, id, kind, cap_base, cap_length);
}

enum vos_pool_status vos_pool_clear_holder(struct vos_pool *pool, uint32_t id)
{
  if (pool == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  for (uint32_t i = 0u; i < pool->holder_count; ++i) {
    if (pool->holders[i].active && pool->holders[i].id == id) {
      pool->holders[i].active = 0u;
      pool->holders[i].cap_base = 0u;
      pool->holders[i].cap_length = 0u;
    }
  }
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_clear_registers(struct vos_pool *pool, uint32_t slot_index)
{
  if (pool == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  if (slot_index >= pool->plan.slot_count) {
    return VOS_POOL_ERR_OUT_OF_RANGE;
  }
  if (pool->slots[slot_index].phase != VOS_SLOT_PENDING) {
    return VOS_POOL_ERR_NO_PENDING;
  }
  const uint64_t slot_base = pool->plan.slots[slot_index].base;
  const uint64_t slot_len = pool->plan.classes[pool->plan.slots[slot_index].cls].length;
  for (uint32_t i = 0u; i < pool->holder_count; ++i) {
    struct vos_pool_holder *entry = &pool->holders[i];
    if (entry->active && entry->kind == VOS_HOLDER_REG &&
        extents_overlap(entry->cap_base, entry->cap_length, slot_base, slot_len)) {
      entry->active = 0u;
      entry->cap_base = 0u;
      entry->cap_length = 0u;
    }
  }
  return VOS_POOL_OK;
}

static enum vos_pool_status check_pending_holders(const struct vos_pool *pool)
{
  enum vos_pool_status status = VOS_POOL_ERR_NO_PENDING;
  for (uint32_t slot_index = 0u; slot_index < pool->plan.slot_count; ++slot_index) {
    if (pool->slots[slot_index].phase != VOS_SLOT_PENDING) {
      continue;
    }
    status = VOS_POOL_OK;
    const uint64_t slot_base = pool->plan.slots[slot_index].base;
    const uint64_t slot_len = pool->plan.classes[pool->plan.slots[slot_index].cls].length;
    for (uint32_t holder_index = 0u; holder_index < pool->holder_count; ++holder_index) {
      const struct vos_pool_holder *holder = &pool->holders[holder_index];
      if (holder->active &&
          (holder->kind == VOS_HOLDER_REG || holder->kind == VOS_HOLDER_SAVED_CTX ||
           holder->kind == VOS_HOLDER_STORED_CELL) &&
          extents_overlap(holder->cap_base, holder->cap_length, slot_base, slot_len)) {
        return VOS_POOL_ERR_HOLDER_ACTIVE;
      }
    }
  }
  return status;
}

int vos_pool_no_holder_for_pending(const struct vos_pool *pool)
{
  if (pool == 0) {
    return 0;
  }
  const enum vos_pool_status status = check_pending_holders(pool);
  return status == VOS_POOL_OK || status == VOS_POOL_ERR_NO_PENDING;
}

enum vos_pool_status vos_pool_barrier(struct vos_pool *pool)
{
  if (pool == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  const enum vos_pool_status pending = check_pending_holders(pool);
  if (pending != VOS_POOL_OK) {
    return pending;
  }
  if (pool->effects != 0) {
    const uint64_t mask = vos_kernel_retirement_mask(pool->effects, pool->effect_members);
    if (mask == 0u) {
      return VOS_POOL_ERR_BARRIER_INCOMPLETE;
    }
    *pool->effects->bitmap |= mask;
    if (!vos_kernel_publication(pool->effects, pool->effects->epoch, mask,
                                *pool->effects->bitmap)) {
      return VOS_POOL_ERR_BARRIER_INCOMPLETE;
    }
    struct vos_completion done = {0};
    if (!vos_kernel_retire(pool->effects, pool->effect_members, &done) ||
        !vos_semantic_completion(&done)) {
      return VOS_POOL_ERR_BARRIER_INCOMPLETE;
    }
    pool->epoch = pool->effects->epoch;
  }
  for (uint32_t i = 0u; i < pool->plan.slot_count; ++i) {
    if (pool->slots[i].phase == VOS_SLOT_PENDING) {
      pool->slots[i].phase = VOS_SLOT_BARRIER;
      pool->slots[i].in_sweep = 0u;
    }
  }
  POOL_TRACE(pool, VOS_PEV_BARRIER_DONE, 0u, 0u, 0u, 0u, 0u);
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_sweep_begin(struct vos_pool *pool)
{
  if (pool == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  if (pool->sweep_active) {
    return VOS_POOL_ERR_SWEEP_ACTIVE;
  }
  int started = 0;
  for (uint32_t i = 0u; i < pool->plan.slot_count; ++i) {
    if (pool->slots[i].phase == VOS_SLOT_BARRIER) {
      pool->slots[i].phase = VOS_SLOT_SWEEPING;
      pool->slots[i].in_sweep = 1u;
      started = 1;
    }
  }
  if (!started) {
    return VOS_POOL_ERR_NO_BARRIER;
  }
  pool->sweep_active = 1u;
  POOL_TRACE(pool, VOS_PEV_SWEEP_BEGIN, 0u, 0u, 0u, 0u, 0u);
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_sweep_end(struct vos_pool *pool)
{
  if (pool == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  const enum vos_pool_status parent_status = check_parent_chain(pool);
  if (parent_status != VOS_POOL_OK) {
    return parent_status;
  }
  if (!pool->sweep_active) {
    return VOS_POOL_ERR_NO_SWEEP;
  }
  for (uint32_t i = 0u; i < pool->plan.slot_count; ++i) {
    if (pool->slots[i].phase == VOS_SLOT_SWEEPING && pool->slots[i].in_sweep) {
      pool->slots[i].phase = VOS_SLOT_FREE;
      pool->slots[i].grant = (struct vos_pool_grant){0};
      pool->slots[i].in_sweep = 0u;
      pool->slots[i].has_child = 0u;
      pool->slots[i].zeroed = 0u;
    }
  }
  pool->sweep_active = 0u;
  POOL_TRACE(pool, VOS_PEV_SWEEP_END, 0u, 0u, 0u, 0u, 0u);
  return VOS_POOL_OK;
}

enum vos_pool_status vos_pool_heap_init(struct vos_pool *parent,
                                        const struct vos_pool_grant *parent_grant,
                                        struct vos_pool *child,
                                        const struct vos_pool_size_class *classes,
                                        uint32_t class_count,
                                        const struct vos_pool_slot_layout *slots,
                                        uint32_t slot_count, uint64_t issuer_id)
{
  if (parent == 0 || parent_grant == 0 || child == 0 || classes == 0 || slots == 0 ||
      class_count == 0u || class_count > VOS_POOL_MAX_CLASSES ||
      slot_count == 0u || slot_count > VOS_POOL_MAX_SLOTS ||
      issuer_id == 0u || issuer_id == parent->issuer_id) {
    return VOS_POOL_ERR_INVALID;
  }
  uint32_t slot_index = 0u;
  const enum vos_pool_status grant_status = vos_pool_grant_live(parent, parent_grant, &slot_index);
  if (grant_status != VOS_POOL_OK) {
    return grant_status;
  }
  if (parent->slots[slot_index].has_child) {
    return VOS_POOL_ERR_CHILD_EXISTS;
  }
  struct vos_pool_plan child_plan = {0};
  child_plan.island = parent->plan.island;
  child_plan.memory_class = parent->plan.memory_class;
  child_plan.base = parent_grant->base;
  child_plan.span = parent_grant->length;
  child_plan.class_count = class_count;
  for (uint32_t i = 0u; i < class_count; ++i) {
    child_plan.classes[i] = classes[i];
  }
  child_plan.slot_count = slot_count;
  for (uint32_t i = 0u; i < slot_count; ++i) {
    child_plan.slots[i] = slots[i];
  }
  child_plan.quarantine_allowance = parent_grant->length;
  const uint64_t offset = parent_grant->base - parent->plan.base;
  const enum vos_pool_status init_status =
      vos_pool_init(child, &child_plan, parent->backing + offset, parent_grant->length, issuer_id);
  if (init_status != VOS_POOL_OK) {
    return init_status;
  }
  child->parent = parent;
  child->parent_grant = *parent_grant;
  parent->slots[slot_index].has_child = 1u;
  return VOS_POOL_OK;
}

enum vos_pool_status vos_domain_pools_init(struct vos_domain_pools *domain,
                                           const struct vos_domain_pool_binding *bindings,
                                           uint32_t pool_count,
                                           const struct vos_domain_launch *launches,
                                           uint32_t member_count)
{
  if (domain == 0 || bindings == 0 || launches == 0 ||
      pool_count == 0u || pool_count > VOS_POOL_MAX_POOLS ||
      member_count == 0u || member_count > VOS_POOL_MAX_MEMBERS) {
    return VOS_POOL_ERR_SHAPE;
  }
  for (uint32_t i = 0u; i < pool_count; ++i) {
    const struct vos_pool *pool = bindings[i].pool;
    if (pool == 0) {
      return VOS_POOL_ERR_INVALID;
    }
    const enum vos_pool_status plan_status = vos_pool_plan_validate(&pool->plan);
    if (plan_status != VOS_POOL_OK) {
      return plan_status;
    }
    if (bindings[i].island != pool->plan.island ||
        bindings[i].memory_class != pool->plan.memory_class) {
      return VOS_POOL_ERR_FOREIGN_ISLAND;
    }
  }
  for (uint32_t i = 0u; i < pool_count; ++i) {
    const struct vos_pool *left_pool = bindings[i].pool;
    for (uint32_t j = i + 1u; j < pool_count; ++j) {
      const struct vos_pool *right_pool = bindings[j].pool;
      if (bindings[i].island == bindings[j].island &&
          bindings[i].memory_class == bindings[j].memory_class) {
        return VOS_POOL_ERR_OVERLAP;
      }
      if (extents_overlap(left_pool->plan.base, left_pool->plan.span,
                          right_pool->plan.base, right_pool->plan.span)) {
        return VOS_POOL_ERR_OVERLAP;
      }
      if (!revocation_granules_disjoint(left_pool->plan.base, left_pool->plan.span,
                                        right_pool->plan.base, right_pool->plan.span)) {
        return VOS_POOL_ERR_SHARED_GRANULE;
      }
    }
  }
  for (uint32_t m = 0u; m < member_count; ++m) {
    for (uint32_t n = m + 1u; n < member_count; ++n) {
      if (launches[m].member == launches[n].member) {
        return VOS_POOL_ERR_SHAPE;
      }
    }
    const uint32_t island = launches[m].island;
    for (uint32_t c = 0u; c < pool_count; ++c) {
      const uint32_t memory_class = bindings[c].memory_class;
      int found = 0;
      for (uint32_t k = 0u; k < pool_count; ++k) {
        if (bindings[k].island == island && bindings[k].memory_class == memory_class) {
          found = 1;
          break;
        }
      }
      if (!found) {
        return VOS_POOL_ERR_MISSING_POOL;
      }
    }
  }
  domain->pool_count = pool_count;
  for (uint32_t i = 0u; i < pool_count; ++i) {
    domain->pools[i] = bindings[i];
  }
  domain->member_count = member_count;
  for (uint32_t i = 0u; i < member_count; ++i) {
    domain->launches[i] = launches[i];
  }
  return VOS_POOL_OK;
}

enum vos_pool_status vos_domain_pools_allocate(struct vos_domain_pools *domain, uint32_t holder,
                                               uint32_t memory_class, uint32_t class_index,
                                               struct vos_pool_grant *out_grant)
{
  if (domain == 0 || out_grant == 0) {
    return VOS_POOL_ERR_INVALID;
  }
  int found_member = 0;
  uint32_t island = 0u;
  for (uint32_t i = 0u; i < domain->member_count; ++i) {
    if (domain->launches[i].member == holder) {
      found_member = 1;
      island = domain->launches[i].island;
      break;
    }
  }
  if (!found_member) {
    return VOS_POOL_ERR_FOREIGN_ISLAND;
  }
  for (uint32_t i = 0u; i < domain->pool_count; ++i) {
    if (domain->pools[i].island == island &&
        domain->pools[i].memory_class == memory_class) {
      return vos_pool_alloc(domain->pools[i].pool, holder, class_index, island, out_grant);
    }
  }
  return VOS_POOL_ERR_MISSING_POOL;
}
