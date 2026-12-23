// SPDX-License-Identifier: Apache-2.0
/* Host cuts at the actual index store. The producer and consumer run serially. */
#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "vos_copy_service.h"

#ifdef NDEBUG
#error The restart controls require active assertions
#endif

enum cut { RUN, BEFORE_HEAD, AFTER_HEAD };
static enum cut stop;
static jmp_buf interrupted;
static vos_copy_ring ring;
static uint32_t signal_result;

static void store_index(vos_copy_atomic_index *index, uint8_t value)
{
    if (index == &ring.produced && stop == BEFORE_HEAD) longjmp(interrupted, 1);
    vos_copy_index_store(index, value);
    if (index == &ring.produced && stop == AFTER_HEAD) longjmp(interrupted, 1);
}

#undef vos_copy_index_store
#define vos_copy_index_store(p, v) store_index((p), (v))
#include "copy_service.c"

static void expect_empty(void)
{
    uint8_t out[] = {91, 92, 93};
    size_t length = 94;
    uint32_t request = 95;
    assert(!vos_copy_take(&ring, out, sizeof out, &length, &request));
    assert(out[0] == 91 && out[1] == 92 && out[2] == 93 && length == 94 && request == 95);
}

static void expect_once(const uint8_t *expected, size_t count)
{
    uint8_t out[] = {91, 92, 93};
    size_t length = 0;
    uint32_t request = 0;
    assert(vos_copy_take(&ring, out, sizeof out, &length, &request));
    assert(request == 7 && length == count && memcmp(out, expected, count) == 0);
    assert(out[2] == 93 && (count == 2 || out[1] == 92));
    expect_empty();
}

static void exercise(enum cut point, uint32_t base, bool drain)
{
    const uint8_t old[] = {0x71, 0x72};
    const uint8_t fresh[] = {0x45};
    assert(vos_copy_init_generation(&ring, 1));
    vos_copy_index_store(&ring.produced, base);
    vos_copy_index_store(&ring.consumed, base);
    assert(vos_copy_prepare_sleep(&ring));
    signal_result = 99;
    stop = point;
    if (setjmp(interrupted) == 0) {
        (void)vos_copy_submit(&ring, 1, 7, 0, old, sizeof old, sizeof old, &signal_result);
        assert(0 && "missed publication cut");
    }
    stop = RUN;
    const vos_copy_payload *const slot = &ring.slots[base % VOS_COPY_CAPACITY];
    assert(slot->life.state == VOS_COPY_SUBMITTED && slot->life.request == 7);
    assert(slot->length == sizeof old && memcmp(slot->bytes, old, sizeof old) == 0);
    assert(signal_result == 99 && vos_copy_word_load(&ring.armed) == 1);
    assert(vos_copy_index_load(&ring.consumed) == base);
    if (point == BEFORE_HEAD) {
        assert(vos_copy_index_load(&ring.produced) == base);
        expect_empty();
    } else {
        assert(vos_copy_index_load(&ring.produced) == (base + 1) % VOS_COPY_INDEX_SPAN);
        if (drain) expect_once(old, sizeof old);
    }

    /* Both endpoints are quiescent. The fixture supplies the fresh generation. */
    assert(vos_copy_init_generation(&ring, 2));
    assert(vos_copy_index_load(&ring.produced) == 0 && vos_copy_index_load(&ring.consumed) == 0);
    assert(vos_copy_word_load(&ring.armed) == 0);
    assert(slot->life.state == VOS_COPY_FREE && !slot->life.readers && !slot->life.validated);
    assert(slot->life.request == 0 && slot->length == 0);
    expect_empty();
    assert(vos_copy_prepare_sleep(&ring));
    assert(!vos_copy_submit(&ring, 1, 7, 0, old, sizeof old, sizeof old, &signal_result));
    assert(signal_result == 99 && vos_copy_word_load(&ring.armed) == 1);
    expect_empty();
    assert(vos_copy_submit(&ring, 2, 7, 0, fresh, sizeof fresh, sizeof fresh, &signal_result));
    assert(signal_result == 1 && vos_copy_word_load(&ring.armed) == 0);
    assert(!vos_copy_submit(&ring, 1, 7, 0, old, sizeof old, sizeof old, &signal_result));
    expect_once(fresh, sizeof fresh);
}

int main(void)
{
    for (uint32_t base = 0; base < VOS_COPY_INDEX_SPAN; ++base) {
        exercise(BEFORE_HEAD, base, false);
        exercise(AFTER_HEAD, base, false);
        exercise(AFTER_HEAD, base, true);
    }
    puts("copy restart: ok");
    return 0;
}
