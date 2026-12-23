// SPDX-License-Identifier: Apache-2.0
/* Native [end of burst observations](../../../docs/implementation/contracts/roster-measurement.md#partial-batches-at-the-end-of-a-burst).
 * Single threaded. The producer runs at a selected cut of the real sleep
 * protocol. The executive supplies logical releases for the test frame. */
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "vos_copy_service.h"
#include "vos_effects.h"

#ifdef NDEBUG
#error Burst measurements require active assertions
#endif

enum placement { BEFORE, BETWEEN, AFTER };
enum { HANDOFF, REPLENISH, DRAIN };
static const struct vos_frame frame = {
    .major_frame = 3, .slot_count = 3,
    .slots = {{.tenant = HANDOFF, .offset = 0, .width = 1},
              {.tenant = REPLENISH, .offset = 1, .width = 1},
              {.tenant = DRAIN, .offset = 2, .width = 1}}
};
static struct vos_exec cursor;
static uint64_t tick, bitmap;
static struct vos_kernel_effect_state effects;
static vos_copy_ring ring;
static uint32_t credits, count, high_water, published, completed;
static uint32_t results[VOS_COPY_MAX_BATCH], signals[VOS_COPY_MAX_BATCH];
static vos_copy_request submissions[VOS_COPY_MAX_BATCH];
static uint8_t payloads[VOS_COPY_MAX_BATCH][2];
static enum placement side;
static int observing, recheck;

static void marker(const char *kind)
{
    printf("%s %" PRIu64 "\n", kind, tick);
}

static void event(const char *kind, uint32_t id)
{
    printf("%s %" PRIu64 " %u\n", kind, tick, id);
}

static uint32_t queued(void)
{
    const vos_copy_view view = {
        .produced = vos_copy_index_load(&ring.produced),
        .consumed = vos_copy_index_load(&ring.consumed),
    };
    assert(vos_copy_view_valid(&view));
    return vos_copy_occupancy(&view);
}

static void store_index(vos_copy_atomic_index *index, uint8_t value)
{
    const uint32_t prior = vos_copy_index_load(index);
    vos_copy_index_store(index, value);
    if (!observing)
        return;
    assert(value == (prior + 1) % VOS_COPY_INDEX_SPAN);
    const vos_copy_slot *const slot = &ring.slots[prior % VOS_COPY_CAPACITY].life;
    if (index == &ring.produced) {
        assert(vos_exec_tenant(&frame, &cursor) == HANDOFF);
        assert(published < count && slot->state == VOS_COPY_SUBMITTED);
        assert(slot->request == submissions[published].request);
        ++published;
        const uint32_t depth = queued();
        if (depth > high_water)
            high_water = depth;
        event("publish", slot->request);
    } else {
        assert(index == &ring.consumed && vos_exec_tenant(&frame, &cursor) == DRAIN);
        assert(completed < published && slot->state == VOS_COPY_RECLAIMED);
        assert(slot->request == submissions[completed].request);
        ++completed;
        event("complete", slot->request);
    }
}

/* The fixture grants issue credits separately from the consumer's budget. */
static int reserve(uint32_t n)
{
    if (!n || n > credits)
        return 0;
    credits -= n;
    return 1;
}

static void publish(uint32_t n)
{
    assert(n <= count - published && reserve(n));
    const uint32_t first = published;
    assert(vos_copy_submit_batch(&ring, submissions + first, n, results + first, signals + first));
    assert(published == first + n);
    for (uint32_t i = first; i < published; ++i) {
        assert(results[i] == 1 && signals[i] <= 1);
        if (signals[i])
            assert(vos_kernel_notify(&effects, 0, effects.epoch));
        memset(payloads[i], 0, sizeof payloads[i]);
    }
}

static void store_arm(vos_copy_atomic_word *word, uint32_t value)
{
    vos_copy_word_store(word, value);
    if (observing) {
        assert(word == &ring.armed && value == 1);
        marker("arm");
        if (side == BETWEEN)
            publish(1);
        recheck = 1;
    }
}

static uint8_t load_index(const vos_copy_atomic_index *index)
{
    const uint8_t value = vos_copy_index_load(index);
    if (recheck == 1) {
        assert(index == &ring.produced);
        recheck = 2;
    } else if (recheck == 2) {
        assert(index == &ring.consumed);
        recheck = 0;
        marker("recheck");
    }
    return value;
}

#undef vos_copy_index_load
#undef vos_copy_index_store
#undef vos_copy_word_store
#define vos_copy_index_load(p) load_index((p))
#define vos_copy_index_store(p, v) store_index((p), (v))
#define vos_copy_word_store(p, v) store_arm((p), (v))
#include "copy_service.c"

static void visit(uint32_t tenant)
{
    assert(vos_exec_tenant(&frame, &cursor) == tenant);
    assert(vos_exec_release(&frame, &cursor, &tick));
}

static void prepare_burst(void)
{
    observing = 0;
    vos_copy_init(&ring);
    const uint8_t base = VOS_COPY_INDEX_SPAN - 1;
    vos_copy_index_store(&ring.produced, base);
    vos_copy_index_store(&ring.consumed, base);
    /* The previous empty visit left the receiver armed. */
    assert(vos_copy_prepare_sleep(&ring));
    assert(!effects.unit[0].pending);
    credits = count;
    high_water = published = completed = 0;
    for (uint32_t i = 0; i < count; ++i) {
        payloads[i][0] = (uint8_t)(i + 1);
        payloads[i][1] = (uint8_t)(i ^ 0x5a);
        submissions[i] = (vos_copy_request){
            .generation = VOS_COPY_GENERATION, .request = i + 1, .operation = i % 2,
            .source = payloads[i], .extent = sizeof payloads[i], .length = sizeof payloads[i]
        };
        results[i] = signals[i] = 99;
    }
    observing = 1;
}

static void drain(uint32_t batch)
{
    assert(vos_kernel_copy_wait(&effects, 0, effects.epoch) == 0);
    marker("hint");
    assert(!effects.unit[0].pending && queued() == count && high_water == count);
    assert(vos_kernel_copy_begin(&effects, 0, effects.epoch));
    for (uint32_t i = 0; i < batch && queued() != 0; ++i) {
        const uint32_t tail = vos_copy_index_load(&ring.consumed);
        const uint32_t live = ring.slots[tail % VOS_COPY_CAPACITY].life.request;
        event("service", live);
        uint8_t bytes[] = {0, 0, 0xff};
        size_t length = 0;
        uint32_t request = 0;
        assert(vos_copy_take(&ring, bytes, sizeof bytes, &length, &request));
        assert(request == live && request == i + 1 && completed == i + 1);
        assert(length == 2 && bytes[0] == i + 1 && bytes[1] == (i ^ 0x5a) && bytes[2] == 0xff);
        printf("result %u %u %zu %u\n", request, submissions[i].operation, length, signals[i]);
    }
    assert(vos_kernel_copy_complete(&effects, 0, effects.epoch));
    assert(!queued() && completed == count && published == count);
    printf("end %u\n", high_water);
    observing = 0;
}

static void exercise(uint32_t batch, int withheld)
{
    visit(HANDOFF);
    prepare_burst();
    printf("burst %u %u %u %d\n", batch, count, (unsigned)side, withheld);
    if (side == BEFORE)
        publish(count);
    else if (count > 1)
        publish(count - 1);
    const int quiet = vos_copy_prepare_sleep(&ring);
    assert(!recheck);
    assert(quiet == (side == AFTER && count == 1));
    if (side == AFTER)
        publish(1);
    assert(!credits && published == count);
    assert(!reserve(1));
    for (uint32_t i = 0; i < count; ++i)
        assert(signals[i] == (i == 0 || (i == count - 1 && side != BEFORE)));
    assert(vos_exec_advance(&frame, &cursor));
    visit(REPLENISH);
    if (!withheld) {
        credits += count;
        marker("credit");
    }
    assert(vos_exec_advance(&frame, &cursor));
    visit(DRAIN);
    assert(credits == (withheld ? 0U : count));
    drain(batch);
    assert(reserve(1) == !withheld);
    assert(vos_exec_advance(&frame, &cursor));
}

int main(void)
{
    const struct vos_supervisor_manifest manifest = {.units = 1, .restart_members = 1};
    const vos_cap_t root = {.value = 0, .tag = 1};
    const uint64_t mask = 1;
    struct vos_supervisor_epoch snapshot;
    uint64_t epoch;
    assert(vos_kernel_effect_init(&effects, &manifest, UINT64_C(0x100000009)));
    assert(vos_kernel_effect_bind(&effects, &root, &mask, &bitmap, &tick, 1));
    assert(vos_kernel_acquire(&effects, &snapshot, &epoch));
    const struct vos_supervisor_start start = {.unit = 0, .epoch = epoch};
    assert(vos_kernel_start(&effects, &start));
    vos_kernel_release(&effects);
    assert(vos_frame_validate(&frame) == VOS_OK);
    for (uint32_t batch = 1; batch <= VOS_COPY_MAX_BATCH; ++batch) {
        vos_exec_start(&cursor);
        for (count = 1; count <= batch; ++count) {
            if (count != 1 && count != batch - 1)
                continue;
            for (side = BEFORE; side <= AFTER; ++side) {
                exercise(batch, 0);
                exercise(batch, 1);
            }
        }
    }
    return 0;
}
