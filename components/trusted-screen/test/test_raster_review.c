// SPDX-License-Identifier: Apache-2.0
#include "vos_raster_review.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "review check failed: %s at %d\n", #expr, __LINE__); \
    exit(1); \
} } while (0)

static const struct vos_consent_policy requests = {
    .device = {1, 4}, .principal_count = 1, .domain_count = 1,
    .principals = {{0, {1, 4}}}, .domains = {{1, 4}}
};
static const struct vos_review_policy policy = {
    .panel = 1, .layout = 2, .approve = 3, .quiet = 3, .dwell = 2, .timeout = 15
};
static const struct vos_raster pixels = {.width = 1, .height = 1, .rgb = {4, 5, 6}};
static const uint8_t expected[21] = {
    [2] = 2, [12] = 1, [14] = 1, [16] = 24, [17] = 32, [18] = 6, 5, 4
};

struct trial {
    struct vos_consent_queue queue;
    struct vos_raster_binding live;
    struct vos_review_gate gate;
    struct vos_raster_review seen;
    struct vos_review_event event;
    struct vos_raster_endpoint endpoint;
    uint8_t out[sizeof expected + 1];
};

static void begin(struct trial *t, uint64_t now)
{
    if (t->queue.generation == 0) {
        CHECK(vos_consent_init(&t->queue, &requests, 7, 1));
    }
    CHECK(vos_consent_submit(&t->queue, t->queue.generation, 0, 8));
    t->live = (struct vos_raster_binding){
        .session = 11, .snapshot = 12, .recipient = 13, .destination = 14,
        .ceiling = sizeof expected
    };
    CHECK(vos_consent_inspect(&t->queue, 0, &t->live.request));
    struct vos_raster_review preview = {0};
    CHECK(vos_review_begin(&t->gate, &t->queue, &policy, now, t->queue.last_review + 1,
                           &t->live, &pixels, &preview));
    t->seen = (struct vos_raster_review){.binding = t->live, .pixels = pixels};
    CHECK(preview.pixels.width == 1 && preview.pixels.height == 1 &&
          memcmp(preview.pixels.rgb, pixels.rgb, 3) == 0);
    t->event = (struct vos_review_event){
        .review = &t->seen, .panel = 1, .layout = 2, .control = 3,
        .latched = true, .continuous = true
    };
    t->endpoint = (struct vos_raster_endpoint){
        .authority = t->live, .output = t->out, .capacity = sizeof expected
    };
}

static void step(struct trial *t, uint64_t tick, enum vos_review_signal signal, bool deliver)
{
    ++t->event.sequence;
    t->event.tick = tick;
    t->event.signal = signal;
    memset(t->out, 0xa5, sizeof t->out);
    const size_t count = vos_review_step(&t->gate, &t->queue, &t->event, &t->live, &t->endpoint);
    CHECK(count == (deliver ? sizeof expected : 0));
    CHECK(memcmp(t->out, expected, count) == 0);
    for (size_t i = count; i < sizeof t->out; ++i) {
        CHECK(t->out[i] == 0xa5);
    }
}

static void boundaries(void)
{
    for (uint64_t quiet = 2; quiet <= 4; ++quiet) {
        for (uint64_t dwell = 1; dwell <= 3; ++dwell) {
            for (uint64_t end = 14; end <= 16; ++end) {
                struct trial t = {0};
                begin(&t, 0);
                step(&t, end - dwell - quiet - 1, VOS_REVIEW_PRESENTED, false);
                step(&t, end - dwell - quiet, VOS_REVIEW_NEUTRAL, false);
                step(&t, end - dwell, VOS_REVIEW_DOWN, false);
                step(&t, end, VOS_REVIEW_UP, quiet >= 3 && dwell >= 2 && end < 15);
                step(&t, end, VOS_REVIEW_UP, false);
            }
        }
    }
}

static void delayed_frame(void)
{
    struct trial t = {0};
    begin(&t, 0);
    step(&t, 0, VOS_REVIEW_NEUTRAL, false);
    step(&t, 3, VOS_REVIEW_DOWN, false);
    step(&t, 5, VOS_REVIEW_UP, false);
    step(&t, 5, VOS_REVIEW_DOWN, false);
    step(&t, 6, VOS_REVIEW_PRESENTED, false);
    step(&t, 7, VOS_REVIEW_HELD, false);
    step(&t, 8, VOS_REVIEW_UP, false);
    step(&t, 9, VOS_REVIEW_DOWN, false);
    step(&t, 11, VOS_REVIEW_UP, false);
    step(&t, 12, VOS_REVIEW_DOWN, false);
    step(&t, 14, VOS_REVIEW_UP, false);
    step(&t, 15, VOS_REVIEW_DOWN, false);
    CHECK(!t.gate.service.pending);

    begin(&t, 16);
    step(&t, 18, VOS_REVIEW_PRESENTED, false);
    step(&t, 21, VOS_REVIEW_DOWN, false); /* No neutral observation yet. */
    step(&t, 23, VOS_REVIEW_UP, false);
    step(&t, 25, VOS_REVIEW_NEUTRAL, false);
    step(&t, 26, VOS_REVIEW_DOWN, false);
    step(&t, 27, VOS_REVIEW_HELD, false);
    step(&t, 28, VOS_REVIEW_UP, true);
    CHECK(!t.gate.service.pending);
    step(&t, 29, VOS_REVIEW_UP, false);
}

static void press(struct trial *t)
{
    begin(t, 0);
    step(t, 1, VOS_REVIEW_PRESENTED, false);
    step(t, 2, VOS_REVIEW_NEUTRAL, false);
    step(t, 5, VOS_REVIEW_DOWN, false);
}

static void interruptions(void)
{
    for (unsigned int test = 0; test < 23; ++test) {
        struct trial t = {0};
        press(&t);
        const struct vos_raster_review previous = t.seen;
        enum vos_review_signal signal = VOS_REVIEW_HELD;
        uint64_t tick = 6;
        switch (test) {
        case 0: t.event.latched = false; break;
        case 1: t.event.continuous = false; break;
        case 2: ++t.event.panel; break;
        case 3: ++t.event.layout; break;
        case 4: ++t.event.sequence; break;
        case 5: --t.event.sequence; break;
        case 6: tick = 4; break;
        case 7: ++t.seen.binding.request.handle.generation; break;
        case 8: ++t.seen.binding.request.handle.serial; break;
        case 9: ++t.seen.binding.session; break;
        case 10: ++t.seen.binding.recipient; break;
        case 11: ++t.seen.binding.destination; break;
        case 12: ++t.seen.binding.snapshot; break;
        case 13: ++t.seen.pixels.rgb[2]; break;
        case 14: ++t.seen.pixels.height; break;
        case 15: ++t.live.recipient; break;
        case 16: CHECK(vos_consent_restart(&t.queue, 8)); break;
        case 17: signal = VOS_REVIEW_ABORT; break;
        case 18: vos_review_cancel(&t.gate); break;
        case 19: signal = VOS_REVIEW_PRESENTED; break;
        case 20: begin(&t, 6); t.event.review = &previous; signal = VOS_REVIEW_PRESENTED; break;
        case 21: t.event.review = NULL; break;
        case 22: ++t.queue.last_review; break;
        }
        step(&t, tick, signal, false);
        CHECK(!t.gate.service.pending);
        t.seen = previous;
        t.event.review = &t.seen;
        t.event.latched = true;
        t.event.continuous = true;
        step(&t, 7, VOS_REVIEW_UP, false);
    }
}

static void contacts(void)
{
    for (unsigned int test = 0; test < 6; ++test) {
        struct trial t = {0};
        press(&t);
        switch (test) {
        case 0: step(&t, 6, VOS_REVIEW_AMBIGUOUS, false); break;
        case 1: step(&t, 6, VOS_REVIEW_DOWN, false); break;
        case 2: step(&t, 6, VOS_REVIEW_NEUTRAL, false); break;
        case 3:
            ++t.event.control;
            step(&t, 6, VOS_REVIEW_HELD, false);
            --t.event.control;
            step(&t, 7, VOS_REVIEW_HELD, false);
            break;
        case 4: ++t.event.control; break;
        case 5: ++t.endpoint.authority.recipient; break;
        }
        step(&t, 8, VOS_REVIEW_UP, false);
        t.endpoint.authority = t.live;
        t.event.control = policy.approve;
        step(&t, 11, VOS_REVIEW_DOWN, false);
        step(&t, 13, VOS_REVIEW_UP, test != 5);
    }
}

static void invalid_policy(void)
{
    for (unsigned int test = 0; test < 4; ++test) {
        struct trial t = {0};
        press(&t);
        CHECK(vos_consent_submit(&t.queue, 7, 0, 9));
        CHECK(vos_consent_inspect(&t.queue, 0, &t.live.request));
        struct vos_review_policy bad = policy;
        uint64_t now = 6;
        switch (test) {
        case 0: bad.quiet = 0; break;
        case 1: bad.dwell = 0; break;
        case 2: bad.timeout = 5; break;
        case 3: now = UINT64_MAX - 14; break;
        }
        CHECK(!vos_review_begin(&t.gate, &t.queue, &bad, now, 2, &t.live, &pixels, &t.seen));
        CHECK(!t.gate.service.pending);
    }
}

int main(void)
{
    boundaries();
    delayed_frame();
    interruptions();
    contacts();
    invalid_policy();
    puts("raster_review: ok");
    return 0;
}
