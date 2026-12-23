// SPDX-License-Identifier: Apache-2.0
/* Serial native observations for [interrupted copy recovery](../../../docs/implementation/contracts/supervisor-context.md#copy-service-recovery-across-publication).
 * The client survives outside the restarted pair. The fixture owns the
 * policy, root identities, clock samples and architectural scrub premise. */
#define VOS_HOST_MODEL 1
#include "vos_lifecycle.h"
#include "vos_supervisor_context.h"
#include "vos_copy_service.h"
#include "vos_copy_client.h"
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error Recovery controls require active assertions
#endif

enum { PORT, SERVICE, PEER, UNITS, SUPERVISOR, TRANSFER };
enum { VICTIMS = (1U << PORT) | (1U << SERVICE), ALL = VICTIMS | (1U << PEER) };
enum { SESSION = 34, REQUEST = 7, ROUNDS = 5 };
enum cut { CONTROL, BEFORE_HEAD, AFTER_HEAD, ACCEPTED, BEFORE_TAIL, AFTER_TAIL };
enum defect { VALID, NO_BITMAP, NO_SCRUB, OLD_ROOT, STALE_START, BAD_GRANTS };
static const uint64_t initial_epoch = UINT64_C(0x100000007);
static const uint8_t original[] = {0x71, 0x72}, fresh[] = {0x23, 0x24};
static const struct vos_supervisor_manifest manifest = {
    .units = UNITS, .order = {PORT, SERVICE, PEER}, .edges = {0, 1, 0},
    .backoff_count = 1, .backoff = {45}, .ceiling = 45,
    .restart_members = VICTIMS,
};
static const struct vos_frame schedule = {
    .major_frame = 30, .slot_count = 3,
    .slots = {{.tenant = SUPERVISOR, .width = 10},
              {.tenant = TRANSFER, .offset = 10, .width = 10},
              {.tenant = PEER, .offset = 20, .width = 10}},
};

struct reply {
    struct vos_copy_key key;
    size_t length;
    uint8_t bytes[3];
};
static struct {
    uint64_t before;
    struct {
        vos_copy_ring ring;
        struct reply reply;
    } work;
    uint64_t after;
} region;

static struct vos_kernel_effect_state effects;
static struct vos_kernel_lifecycle lifecycle;
static struct vos_copy_client client;
static uint64_t bitmap, now;
static uint8_t request[VOS_CTX_REQ_BYTES], acknowledgment[VOS_CTX_ACK_BYTES];
static vos_copy_ring peer_ring;
static enum cut stop;
static jmp_buf interrupted;
static uint32_t signal_result;
static uint64_t peer_releases[ROUNDS];

static int incomplete(enum defect fault)
{
    return fault == NO_BITMAP || fault == NO_SCRUB || fault == OLD_ROOT;
}

static void store_index(vos_copy_atomic_index *index, uint8_t value)
{
    if ((index == &region.work.ring.produced && stop == BEFORE_HEAD) ||
        (index == &region.work.ring.consumed && stop == BEFORE_TAIL))
        longjmp(interrupted, 1);
    vos_copy_index_store(index, value);
    if ((index == &region.work.ring.produced && stop == AFTER_HEAD) ||
        (index == &region.work.ring.consumed && stop == AFTER_TAIL))
        longjmp(interrupted, 1);
}

static void observe_accept(const vos_copy_ring *ring)
{
    if (ring == &region.work.ring && stop == ACCEPTED)
        longjmp(interrupted, 1);
}

#undef vos_copy_index_store
#define vos_copy_index_store(p, v) store_index((p), (v))
#include "observed_copy_service.c"
#include "copy_client.c"

static void put(uint8_t *wire, uint32_t word, uint64_t value)
{
    for (uint32_t i = 0; i < VOS_CTX_WORD_BYTES; ++i)
        wire[word * VOS_CTX_WORD_BYTES + i] = (uint8_t)(value >> (8U * i));
}

static uint64_t get(const uint8_t *wire, uint32_t word)
{
    uint64_t value = 0;
    for (uint32_t i = 0; i < VOS_CTX_WORD_BYTES; ++i)
        value |= (uint64_t)wire[word * VOS_CTX_WORD_BYTES + i] << (8U * i);
    return value;
}

static void initialize(uint32_t base)
{
    const vos_cap_t roots[] = {{.value = 0, .tag = 1}, {.value = 1, .tag = 1}, {.value = 2, .tag = 1}};
    const uint64_t masks[] = {1, 2, 4};
    bitmap = 128;
    now = 0;
    stop = CONTROL;
    client = (struct vos_copy_client){.session = SESSION, .generation = VOS_COPY_GENERATION};
    region.before = 41;
    region.after = 42;
    memset(&region.work, 0xad, sizeof region.work);
    assert(vos_copy_init_generation(&region.work.ring, client.generation));
    vos_copy_index_store(&region.work.ring.produced, base);
    vos_copy_index_store(&region.work.ring.consumed, base);
    vos_copy_init(&peer_ring);
    assert(vos_kernel_effect_init(&effects, &manifest, initial_epoch));
    assert(vos_kernel_own(&effects, SERVICE, (uint8_t *)&region.work, sizeof region.work, 0, 0));
    assert(vos_kernel_own(&effects, PEER, (uint8_t *)&peer_ring, sizeof peer_ring, 0, 0));
    assert(vos_kernel_effect_bind(&effects, roots, masks, &bitmap, &now, 1));
    put(acknowledgment, VOS_CTX_ACK_SEQUENCE, 0);
    assert(vos_kernel_lifecycle_init(&lifecycle, &effects, acknowledgment));
}

/* A fresh supervisor reaction uses the real context codec at each boundary. */
static uint32_t prepare(uint32_t desired, enum defect fault)
{
    struct vos_supervisor_context context;
    uint64_t ack[VOS_CTX_ACK_WORDS], plan[VOS_CTX_REQ_WORDS], sequence;
    for (uint32_t i = 0; i < VOS_CTX_ACK_WORDS; ++i)
        ack[i] = get(acknowledgment, i);
    assert(vos_supervisor_context_recover(&manifest, ack, &context));
    const enum vos_supervisor_context_result result =
        vos_supervisor_context_step(&manifest, &context, ack, desired, plan, &sequence);
    assert(result == VOS_SUPERVISOR_CONTEXT_PUBLISH ||
           result == VOS_SUPERVISOR_CONTEXT_IDLE || result == VOS_SUPERVISOR_CONTEXT_WAIT);
    assert((sequence != 0) == (result == VOS_SUPERVISOR_CONTEXT_PUBLISH));
    put(request, VOS_CTX_REQ_SEQUENCE, 0);
    for (uint32_t i = 1; i < VOS_CTX_REQ_WORDS; ++i)
        put(request, i, plan[i]);
    if (fault == STALE_START && sequence == 3)
        put(request, VOS_CTX_REQ_EPOCH, initial_epoch);
    if (fault == BAD_GRANTS && sequence == 3)
        put(request, VOS_CTX_REQ_STARTS + VOS_CTX_START_WORDS + VOS_CTX_START_GRANTS, 0);
    put(request, VOS_CTX_REQ_SEQUENCE, sequence);
    return vos_kernel_lifecycle_prepare(&lifecycle, &effects, request, now);
}

static void publish_ack(void)
{
    put(acknowledgment, VOS_CTX_ACK_SEQUENCE, 0);
    const uint64_t sequence =
        vos_kernel_lifecycle_acknowledge(&lifecycle, &effects, acknowledgment, now + 1);
    put(acknowledgment, VOS_CTX_ACK_SEQUENCE, sequence);
    assert(vos_kernel_lifecycle_published(&lifecycle, &effects, sequence));
    assert(!effects.locked && lifecycle.action == VOS_LIFECYCLE_NONE);
}

static void retire(enum cut point, enum defect fault)
{
    const vos_cap_t replacements[] = {{.value = 3, .tag = 1}, {.value = 4, .tag = 1},
                                      {.value = 2, .tag = 1}};
    const uint64_t masks[] = {fault == OLD_ROOT ? 1U : 8U, 16, 4};
    const vos_cap_t old = effects.unit[SERVICE].grants[PORT];
    assert(old.value == 0 && old.tag == 1);
    assert(prepare(VOS_SUPERVISOR_CONTEXT_RESTART, fault) == VOS_LIFECYCLE_RETIRE);
    assert(lifecycle.members == VICTIMS && vos_kernel_lifecycle_mask(&lifecycle) == 3);
    assert(!vos_kernel_copy_begin(&effects, PORT, initial_epoch));
    assert(!vos_kernel_copy_begin(&effects, SERVICE, initial_epoch));
    if (fault == NO_BITMAP) {
        bitmap |= effects.masks[PORT];
    } else {
        bitmap |= vos_kernel_lifecycle_mask(&lifecycle);
    }
    effects.resident_clean = fault != NO_SCRUB;
    const int completed = vos_kernel_lifecycle_retire_finish(
        &lifecycle, &effects, bitmap, replacements, masks, now);
    publish_ack();
    if (fault == NO_BITMAP) {
        assert(!completed && lifecycle.status == VOS_CTX_STATUS_INCOMPLETE);
        assert(effects.epoch == initial_epoch && effects.started == ALL && effects.retirement_pending);
        assert(!vos_kernel_copy_begin(&effects, SERVICE, initial_epoch));
        assert(region.work.ring.generation == VOS_COPY_GENERATION && client.phase == VOS_COPY_LIVE);
        return;
    }
    assert(bitmap == (128 | 3) && effects.epoch == initial_epoch + 1);
    assert(effects.started == (1U << PEER) && !effects.unit[SERVICE].running);
    assert(!effects.unit[SERVICE].pending && !effects.unit[SERVICE].inflight &&
           effects.unit[SERVICE].depth == 0 && !effects.unit[SERVICE].frames[0][0].tag &&
           !effects.unit[SERVICE].saved[1].tag && !effects.unit[SERVICE].grants[PORT].tag);
    const struct vos_bitmap revoked = {.marked = bitmap};
    assert(!vos_filtered_tag(&revoked, old));
    assert(region.before == 41 && region.after == 42);
    const uint8_t *const bytes = (const uint8_t *)&region.work;
    for (size_t i = 0; i < sizeof region.work; ++i)
        assert(bytes[i] == 0);
    if (fault == NO_SCRUB || fault == OLD_ROOT) {
        assert(!completed && lifecycle.status == VOS_CTX_STATUS_INCOMPLETE);
        assert(effects.retirement_pending || effects.needs_replenish);
        assert(!vos_kernel_copy_begin(&effects, SERVICE, effects.epoch));
        assert(client.phase == VOS_COPY_LIVE);
        return;
    }
    assert(completed && !effects.retirement_pending && !effects.needs_replenish);
    assert(get(acknowledgment, VOS_CTX_ACK_SEQUENCE) == 2 &&
           get(acknowledgment, VOS_CTX_ACK_STATUS) == VOS_CTX_STATUS_OK &&
           get(acknowledgment, VOS_CTX_ACK_PHASE) == VOS_CTX_PHASE_RETIRED &&
           get(acknowledgment, VOS_CTX_ACK_EPOCH) == effects.epoch &&
           get(acknowledgment, VOS_CTX_ACK_DEADLINE) == now + 1 + manifest.backoff[0]);
    const uint64_t next = (uint64_t)VOS_COPY_GENERATION + 1;
    const enum vos_copy_retirement result = vos_copy_client_retire(&client, SESSION, next);
    const int live = point == AFTER_HEAD || point == ACCEPTED || point == BEFORE_TAIL;
    assert(result == (live ? VOS_COPY_PEER_RESTARTED : VOS_COPY_NO_RESULT));
    assert(vos_copy_client_retire(&client, SESSION, next) == VOS_COPY_RETIRE_REFUSED);
    const struct vos_copy_key early = {SESSION, client.generation, REQUEST};
    assert(!vos_copy_client_publish(&client, &early, 0, sizeof fresh));
    assert(vos_copy_init_generation(&region.work.ring, client.generation));
    assert(client.generation == VOS_COPY_GENERATION + 1);
    assert(!vos_copy_index_load(&region.work.ring.produced) &&
           !vos_copy_index_load(&region.work.ring.consumed) &&
           !vos_copy_word_load(&region.work.ring.armed));
}

static void supervisor_visit(uint32_t round, enum cut point, enum defect fault)
{
    if (round == 1 && point != CONTROL) {
        retire(point, fault);
        return;
    }
    const uint32_t desired = round == 0 ? VOS_SUPERVISOR_CONTEXT_INITIAL :
        point == CONTROL || incomplete(fault) ?
        VOS_SUPERVISOR_CONTEXT_HOLD : VOS_SUPERVISOR_CONTEXT_RESTART;
    const uint32_t action = prepare(desired, fault);
    if (round == 0 || (round == 4 && desired == VOS_SUPERVISOR_CONTEXT_RESTART)) {
        if (round == 4 && (fault == STALE_START || fault == BAD_GRANTS)) {
            assert(action == VOS_LIFECYCLE_ACK);
            publish_ack();
            assert(lifecycle.status == (fault == STALE_START ? VOS_CTX_STATUS_STALE : VOS_CTX_STATUS_INVALID));
            assert(effects.started == (1U << PEER));
            return;
        }
        assert(action == VOS_LIFECYCLE_START && effects.locked);
        assert(lifecycle.members == (round == 0 ? ALL : VICTIMS));
        assert(vos_kernel_lifecycle_start_finish(&lifecycle, &effects));
        publish_ack();
        assert(effects.started == ALL && lifecycle.status == VOS_CTX_STATUS_OK);
        assert(lifecycle.last_sequence == (round == 0 ? 1U : 3U));
        const vos_cap_t grant = effects.unit[SERVICE].grants[PORT];
        const struct vos_bitmap observed = {.marked = bitmap};
        assert(vos_filtered_tag(&observed, grant) && grant.value == (round == 0 ? 0U : 3U));
        if (round != 0) {
            const vos_copy_ring *const ring = &region.work.ring;
            assert(client.phase == VOS_COPY_RETIRED);
            assert(vos_copy_client_reopen(&client, SESSION, ring->generation,
                vos_copy_index_load(&ring->produced), vos_copy_index_load(&ring->consumed),
                vos_copy_word_load(&ring->armed)));
        }
    } else {
        assert(action == VOS_LIFECYCLE_NONE);
        publish_ack();
    }
}

static int deliver(const struct reply *reply, uint8_t destination[3])
{
    return vos_copy_client_deliver(&client, &reply->key, reply->bytes, reply->length, destination, 3);
}

static void interrupt_transfer(uint32_t base, enum cut point, struct reply *reference)
{
    vos_copy_ring *const ring = &region.work.ring;
    struct reply *const reply = &region.work.reply;
    const struct vos_copy_key key = {SESSION, ring->generation, REQUEST};
    uint8_t destination[] = {91, 92, 93};
    reply->key = key;
    reply->key.request = 0;
    reply->length = 0;
    signal_result = 99;
    assert(vos_copy_prepare_sleep(ring));
    stop = point;
    if (setjmp(interrupted) == 0) {
        assert(vos_copy_submit(ring, key.generation, key.request, 0, original,
                               sizeof original, sizeof original, &signal_result));
        assert(signal_result == 1 && vos_kernel_notify(&effects, SERVICE, initial_epoch));
        assert(vos_copy_take(ring, reply->bytes, sizeof reply->bytes, &reply->length, &reply->key.request));
        assert(point == CONTROL);
    } else {
        assert(point != CONTROL);
    }
    stop = CONTROL;
    const uint32_t next = (base + 1) % VOS_COPY_INDEX_SPAN;
    const vos_copy_payload *const slot = &ring->slots[base % VOS_COPY_CAPACITY];
    assert(slot->life.request == REQUEST && slot->length == sizeof original &&
           memcmp(slot->bytes, original, sizeof original) == 0);
    assert(signal_result == (point == BEFORE_HEAD || point == AFTER_HEAD ? 99U : 1U));
    assert(vos_copy_word_load(&ring->armed) == (signal_result == 99));
    if (vos_copy_index_load(&ring->produced) == next) {
        assert(vos_copy_client_publish(&client, &key, 0, slot->length));
    } else {
        assert(vos_copy_index_load(&ring->produced) == base && point == BEFORE_HEAD);
        assert(!vos_copy_take(ring, reply->bytes, sizeof reply->bytes, &reply->length, &reply->key.request));
    }
    assert((client.phase == VOS_COPY_LIVE) == (point != BEFORE_HEAD));
    if (point == ACCEPTED)
        assert(slot->life.state == VOS_COPY_ACCEPTED && reply->length == 0);
    if (point == BEFORE_TAIL)
        assert(reply->length == sizeof original && !memcmp(reply->bytes, original, sizeof original));
    if (vos_copy_index_load(&ring->consumed) == next) {
        assert(point == CONTROL || point == AFTER_TAIL);
        assert(deliver(reply, destination));
        assert(!memcmp(destination, original, sizeof original) && destination[2] == 93);
        assert(!deliver(reply, destination));
        if (point == CONTROL)
            *reference = *reply;
    } else {
        assert(vos_copy_index_load(&ring->consumed) == base);
        assert(point != CONTROL && point != AFTER_TAIL);
        assert(destination[0] == 91 && destination[1] == 92 && destination[2] == 93);
    }
}

static void first_fresh(const struct reply *delayed)
{
    vos_copy_ring *const ring = &region.work.ring;
    struct reply *const reply = &region.work.reply;
    const struct vos_copy_key key = {SESSION, ring->generation, REQUEST};
    uint8_t destination[] = {91, 92, 93};
    uint32_t signal = 99;
    assert(vos_copy_prepare_sleep(ring));
    assert(!vos_copy_submit(ring, delayed->key.generation, REQUEST, 0, original,
                            sizeof original, sizeof original, &signal));
    assert(signal == 99 && vos_copy_word_load(&ring->armed) == 1);
    assert(vos_copy_submit(ring, key.generation, REQUEST, 0, fresh, sizeof fresh, sizeof fresh, &signal));
    assert(signal == 1 && vos_kernel_notify(&effects, SERVICE, effects.epoch));
    assert(vos_copy_index_load(&ring->produced) == 1 && vos_copy_index_load(&ring->consumed) == 0);
    assert(vos_copy_client_publish(&client, &key, 0, sizeof fresh));
    assert(!vos_copy_client_publish(&client, &key, 0, sizeof fresh));
    assert(!vos_copy_submit(ring, delayed->key.generation, REQUEST, 0, original,
                            sizeof original, sizeof original, &signal));
    assert(!deliver(delayed, destination));
    struct reply wrong = *delayed;
    wrong.key = key;
    wrong.key.session++;
    assert(!deliver(&wrong, destination));
    wrong.key = key;
    wrong.key.request++;
    assert(!deliver(&wrong, destination));
    wrong.key = key;
    wrong.length--;
    assert(!deliver(&wrong, destination));
    assert(!vos_copy_client_deliver(&client, &key, original, sizeof original, destination, 1));
    assert(destination[0] == 91 && destination[1] == 92 && destination[2] == 93);
    assert(client.phase == VOS_COPY_LIVE);
    reply->key.session = SESSION;
    reply->key.generation = ring->generation;
    assert(vos_copy_take(ring, reply->bytes, sizeof reply->bytes, &reply->length, &reply->key.request));
    assert(vos_copy_index_load(&ring->consumed) == 1);
    assert(deliver(reply, destination));
    assert(!memcmp(destination, fresh, sizeof fresh) && destination[2] == 93);
    assert(!deliver(reply, destination) && !deliver(delayed, destination));
    assert(!memcmp(destination, fresh, sizeof fresh) && destination[2] == 93);
    assert(!vos_copy_take(ring, reply->bytes, sizeof reply->bytes, &reply->length, &reply->key.request));
    assert(!vos_copy_client_publish(&client, &key, 0, sizeof fresh));
}

static void transfer_visit(uint32_t round, uint32_t base, enum cut point,
                           enum defect fault, struct reply *reference)
{
    if (point == CONTROL && round != 0)
        return;
    if (round != 0 && (round != 4 || fault != VALID)) {
        assert(!vos_kernel_copy_begin(&effects, PORT, effects.epoch));
        assert(!vos_kernel_copy_begin(&effects, SERVICE, effects.epoch));
        return;
    }
    if (round != 0) {
        assert(!vos_kernel_copy_begin(&effects, SERVICE, initial_epoch));
        assert(!vos_kernel_notify(&effects, SERVICE, initial_epoch));
        assert(!effects.unit[SERVICE].pending);
    }
    assert(vos_kernel_copy_begin(&effects, PORT, effects.epoch));
    assert(vos_kernel_copy_begin(&effects, SERVICE, effects.epoch));
    assert(vos_kernel_frame_enter(&effects, SERVICE, effects.epoch));
    effects.unit[SERVICE].saved[1] = effects.roots[PORT];
    effects.unit[SERVICE].frames[0][0] = effects.roots[PORT];
    if (round == 0)
        interrupt_transfer(base, point, reference);
    else
        first_fresh(reference);
    /* Both synchronous invocations have stopped, including on the cut.
     * Returning their ownership never supplies a client-side result. */
    assert(!vos_kernel_retirement_mask(&effects, VICTIMS));
    assert(vos_kernel_copy_complete(&effects, PORT, effects.epoch));
    assert(!vos_kernel_retirement_mask(&effects, VICTIMS));
    assert(vos_kernel_copy_complete(&effects, SERVICE, effects.epoch));
    if (point == CONTROL || round != 0)
        assert(vos_kernel_frame_leave(&effects, SERVICE, effects.epoch));
}

static void peer_visit(uint32_t round, enum cut point)
{
    struct vos_kernel_unit *const peer = &effects.unit[PEER];
    if (point == CONTROL)
        peer_releases[round] = now;
    else
        assert(now == peer_releases[round]);
    assert(peer->running && peer->generation == initial_epoch && peer->bytes[0] == round);
    assert(vos_copy_index_load(&peer_ring.produced) == round &&
           vos_copy_index_load(&peer_ring.consumed) == round);
    const uint8_t payload = (uint8_t)(round + 1);
    uint8_t output = 0;
    uint32_t signal = 0, consumed = 0;
    size_t length = 0;
    assert(vos_copy_prepare_sleep(&peer_ring));
    assert(vos_copy_submit(&peer_ring, VOS_COPY_GENERATION, REQUEST, 0,
                           &payload, 1, 1, &signal) && signal == 1);
    assert(vos_copy_take(&peer_ring, &output, 1, &length, &consumed));
    assert(length == 1 && consumed == REQUEST && output == payload);
    peer->bytes[0] = output;
}

static void exercise(uint32_t base, enum cut point, enum defect fault, struct reply *reference)
{
    initialize(base);
    struct vos_exec cursor;
    vos_exec_start(&cursor);
    for (uint32_t round = 0; round < ROUNDS; ++round) {
        for (uint32_t i = 0; i < schedule.slot_count; ++i) {
            assert(vos_exec_release(&schedule, &cursor, &now));
            switch (vos_exec_tenant(&schedule, &cursor)) {
            case SUPERVISOR: supervisor_visit(round, point, fault); break;
            case TRANSFER: transfer_visit(round, base, point, fault, reference); break;
            case PEER: peer_visit(round, point); break;
            default: assert(0);
            }
            assert(vos_exec_advance(&schedule, &cursor));
        }
    }
    assert(effects.unit[PEER].bytes[0] == ROUNDS);
    if (fault == VALID) {
        assert(client.phase == VOS_COPY_DELIVERED);
        assert(client.generation == VOS_COPY_GENERATION + (point != CONTROL));
        assert(effects.started == ALL);
    } else {
        assert(effects.started == (fault == NO_BITMAP ? ALL : (1U << PEER)));
        assert(client.phase == (incomplete(fault) ? VOS_COPY_LIVE : VOS_COPY_RETIRED));
    }
}

static void generation_limits(void)
{
    struct vos_copy_client edge = {.session = SESSION, .generation = UINT32_MAX - 1U};
    assert(vos_copy_client_retire(&edge, SESSION + 1, UINT32_MAX) == VOS_COPY_RETIRE_REFUSED);
    assert(vos_copy_client_retire(&edge, SESSION, (uint64_t)UINT32_MAX + 1) == VOS_COPY_RETIRE_REFUSED);
    assert(vos_copy_client_retire(&edge, SESSION, UINT32_MAX) == VOS_COPY_NO_RESULT);
    assert(!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX - 1U, 0, 0, 0));
    assert(!vos_copy_client_reopen(&edge, SESSION + 1, UINT32_MAX, 0, 0, 0));
    assert(!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 1, 0, 0));
    assert(!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 1, 0));
    assert(!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 0, 1));
    assert(vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 0, 0));
    assert(!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 0, 0));
    const struct vos_copy_key key = {SESSION, UINT32_MAX, REQUEST};
    assert(!vos_copy_client_publish(&edge, &key, VOS_COPY_OPERATION_COUNT, 1));
    assert(!vos_copy_client_publish(&edge, &key, 0, VOS_COPY_MAX_PAYLOAD + 1U));
    assert(vos_copy_client_publish(&edge, &key, 0, 1));
    assert(vos_copy_client_retire(&edge, SESSION, (uint64_t)UINT32_MAX + 1) == VOS_COPY_RETIRE_REFUSED);
    assert(edge.phase == VOS_COPY_LIVE && edge.generation == UINT32_MAX);
}

int main(void)
{
    assert(vos_frame_validate(&schedule) == VOS_OK);
    generation_limits();
    for (uint32_t base = 0; base < VOS_COPY_INDEX_SPAN; ++base) {
        struct reply reference = {0};
        exercise(base, CONTROL, VALID, &reference);
        for (enum cut point = BEFORE_HEAD; point <= AFTER_TAIL; ++point)
            exercise(base, point, VALID, &reference);
        for (enum defect fault = NO_BITMAP; fault <= BAD_GRANTS; ++fault)
            exercise(base, ACCEPTED, fault, &reference);
    }
    puts("supervisor copy recovery: ok");
    return 0;
}
