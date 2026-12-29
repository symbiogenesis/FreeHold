// SPDX-License-Identifier: Apache-2.0
/* Linux driver for the [native histories](../native-readers.md). */
#include <stdio.h>
#include <string.h>

#include "vos_pool_readers.h"

enum { WIDTH = 16, COUNT = 2, PAYLOAD = 3, GRANTS = 4, RECEIPTS = 4 };
_Static_assert(VOS_POOL_MAX_READERS == 2, "two-reader fixture");

struct client {
  struct vos_pool pool;
  struct vos_pool_readers readers;
  struct vos_pool_grant grants[GRANTS];
  struct vos_pool_receipt loans[RECEIPTS];
  uint8_t backing[COUNT * WIDTH];
  uint8_t owned[PAYLOAD];
  uint32_t length[COUNT];
  uint32_t kept;
};

static int start(struct client *c)
{
  const struct vos_pool_plan plan = {
    .base = 64u, .span = sizeof c->backing, .class_count = 1u,
    .classes = {{WIDTH, WIDTH, 1u}}, .slot_count = COUNT,
    .slots = {{64u, 0u}, {64u + WIDTH, 0u}}, .quarantine_allowance = sizeof c->backing
  };
  c->readers.pool = &c->pool;
  memset(c->backing, 0xaa, sizeof c->backing);
  return vos_pool_init(&c->pool, &plan, c->backing, sizeof c->backing, 1u) == VOS_POOL_OK;
}

#define REQUIRE(test) do { if (!(test)) { fprintf(stderr, "reader check %d\n", __LINE__); return 1; } } while (0)

static int ownership(void)
{
  struct client c = {0};
  REQUIRE(start(&c));
  struct vos_pool_readers *const readers = &c.readers;
  struct vos_pool_receipt *const loans = c.loans;
  REQUIRE(vos_pool_alloc(&c.pool, 1u, 0u, 0u, c.grants) == VOS_POOL_OK);
  REQUIRE(vos_pool_borrow(readers, c.grants, 7u, &loans[0]) == VOS_POOL_OK);
  REQUIRE(vos_pool_borrow(readers, c.grants, 7u, &loans[1]) == VOS_POOL_OK);
  REQUIRE(loans[0].serial != loans[1].serial);
  struct vos_pool_receipt foreign = loans[0];
  ++foreign.issuer;
  uint8_t before[sizeof c];
  memcpy(before, &c, sizeof c);
  REQUIRE(vos_pool_borrow(readers, c.grants, 7u, &loans[2]) == VOS_POOL_ERR_CAPACITY);
  REQUIRE(vos_pool_close_reader(readers, 8u, &loans[0]) == VOS_POOL_ERR_STALE_OR_FOREIGN);
  REQUIRE(vos_pool_close_reader(readers, 7u, &foreign) == VOS_POOL_ERR_STALE_OR_FOREIGN);
  REQUIRE(memcmp(before, &c, sizeof c) == 0);
  REQUIRE(vos_pool_close_reader(readers, 7u, &loans[0]) == VOS_POOL_OK);
  REQUIRE(vos_pool_client_write(readers, c.grants, 0u, 7u) == VOS_POOL_ERR_HOLDER_ACTIVE);
  REQUIRE(vos_pool_borrow(readers, c.grants, 7u, &loans[2]) == VOS_POOL_OK);
  REQUIRE(vos_pool_close_reader(readers, 7u, &loans[0]) == VOS_POOL_ERR_STALE_OR_FOREIGN);
  REQUIRE(vos_pool_close_reader(readers, 7u, &loans[2]) == VOS_POOL_OK);
  readers->serial = UINT64_MAX;
  memcpy(before, &c, sizeof c);
  REQUIRE(vos_pool_borrow(readers, c.grants, 7u, &loans[2]) == VOS_POOL_ERR_SERIAL_EXHAUSTED);
  REQUIRE(memcmp(before, &c, sizeof c) == 0);
  REQUIRE(vos_pool_close_reader(readers, 7u, &loans[1]) == VOS_POOL_OK);
  REQUIRE(vos_pool_client_write(readers, c.grants, 0u, 7u) == VOS_POOL_OK);
  return 0;
}

struct command {
  char kind;
  unsigned grant, holder, receipt, length;
  unsigned data[PAYLOAD];
};

static enum vos_pool_status execute(struct client *c, const struct command *op)
{
  struct vos_pool_grant *const grant = &c->grants[op->grant];
  struct vos_pool_receipt *const loan = &c->loans[op->receipt];
  enum vos_pool_status status = VOS_POOL_OK;
  uint8_t value = 0u;
  switch (op->kind) {
  case 'a':
    status = vos_pool_alloc(&c->pool, op->grant + 1u, 0u, 0u, grant);
    if (status != VOS_POOL_OK) {
      return status;
    }
    for (unsigned i = 0u; i < WIDTH; ++i) {
      if (vos_pool_read(&c->pool, grant, i, &value) != VOS_POOL_OK || value != 0u) {
        return VOS_POOL_ERR_INVALID;
      }
    }
    c->length[grant->slot] = op->length;
    for (unsigned i = 0u; i < op->length; ++i) {
      status = vos_pool_client_write(&c->readers, grant, i, (uint8_t)op->data[i]);
      if (status != VOS_POOL_OK) {
        return status;
      }
    }
    return VOS_POOL_OK;
  case 'b':
    return vos_pool_borrow(&c->readers, grant, op->holder, loan);
  case 'e':
    return vos_pool_close_reader(&c->readers, op->holder, loan);
  case 'c':
    for (unsigned i = 0u; i < c->length[grant->slot]; ++i) {
      status = vos_pool_read(&c->pool, grant, i, &c->owned[i]);
      if (status != VOS_POOL_OK) {
        return status;
      }
    }
    c->kept = c->length[grant->slot];
    return VOS_POOL_OK;
  case 'r':
    status = vos_pool_release(&c->pool, grant);
    return status == VOS_POOL_OK ? vos_pool_clear_registers(&c->pool, grant->slot) : status;
  case 'd':
    status = vos_pool_barrier(&c->pool);
    if (status == VOS_POOL_OK) {
      status = vos_pool_sweep_begin(&c->pool);
    }
    return status == VOS_POOL_OK ? vos_pool_sweep_end(&c->pool) : status;
  case 'w':
    return vos_pool_client_write(&c->readers, grant, 0u, (uint8_t)op->data[0]);
  case 'v':
    status = vos_pool_read(&c->pool, grant, 0u, &value);
    return status == VOS_POOL_OK && value == op->data[0] ? VOS_POOL_OK : VOS_POOL_ERR_INVALID;
  default:
    return VOS_POOL_ERR_INVALID;
  }
}

static const char *result(enum vos_pool_status status)
{
  switch (status) {
  case VOS_POOL_OK: return "ok";
  case VOS_POOL_ERR_STALE_OR_FOREIGN: return "stale";
  case VOS_POOL_ERR_HOLDER_ACTIVE: return "busy";
  case VOS_POOL_ERR_EXHAUSTED: return "full";
  default: return "unexpected";
  }
}

int main(void)
{
  REQUIRE(ownership() == 0);
  struct client c = {0};
  REQUIRE(start(&c));
  printf("%zu %zu %zu %zu\n", sizeof c, sizeof c.pool, sizeof c.readers, sizeof c.backing);
  for (;;) {
    struct command op = {0};
    const int count = scanf(" %c %u %u %u %u %u %u %u", &op.kind, &op.grant, &op.holder,
                            &op.receipt, &op.length, &op.data[0], &op.data[1], &op.data[2]);
    if (count == EOF) {
      break;
    }
    REQUIRE(count == 8 && op.grant < GRANTS && op.receipt < RECEIPTS && op.length <= PAYLOAD);
    uint8_t before[sizeof c];
    memcpy(before, &c, sizeof c);
    const enum vos_pool_status status = execute(&c, &op);
    REQUIRE(status == VOS_POOL_OK || memcmp(before, &c, sizeof c) == 0);
    unsigned payload = 0u, occupied = 0u, retired = 0u;
    for (unsigned i = 0u; i < COUNT; ++i) {
      const enum vos_slot_phase phase = c.pool.slots[i].phase;
      if (phase != VOS_SLOT_FREE) {
        occupied += WIDTH;
        if (phase == VOS_SLOT_LIVE) {
          payload += c.length[i];
        } else {
          retired += WIDTH;
        }
      }
    }
    printf("%s %u %u %u %u %u %u %u %u\n", result(status), payload + c.kept, payload, occupied,
           retired, (unsigned)c.owned[0], (unsigned)c.owned[1], (unsigned)c.owned[2],
           (unsigned)c.backing[0]);
  }
  return 0;
}
