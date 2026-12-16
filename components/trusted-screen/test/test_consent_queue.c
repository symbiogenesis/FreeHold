/* SPDX-License-Identifier: Apache-2.0 */
#include "vos_consent_queue.h"

#include <assert.h>
#include <stdio.h>

static const struct vos_consent_policy policy = {
    .device = {.pending = 3, .attempts = 8},
    .principal_count = 3,
    .domain_count = 2,
    .principals = {
        {.domain = 0, .limit = {.pending = 1, .attempts = 4}},
        {.domain = 0, .limit = {.pending = 2, .attempts = 4}},
        {.domain = 1, .limit = {.pending = 2, .attempts = 4}},
    },
    .domains = {
        {.pending = 2, .attempts = 5},
        {.pending = 2, .attempts = 6},
    },
};

static void pending_and_holder_service(void)
{
    struct vos_consent_queue queue;
    struct vos_consent_request first;
    struct vos_consent_request second;
    struct vos_consent_request selected = {.request_id = 99};
    assert(vos_consent_init(&queue, &policy, 1, 0));
    assert(!vos_consent_submit(&queue, 0, 0, 7));
    assert(!vos_consent_submit(&queue, 1, 3, 7));
    assert(!vos_consent_submit(&queue, 1, 0, 0));

    assert(vos_consent_submit(&queue, 1, 0, 7));
    assert(vos_consent_submit(&queue, 1, 0, 7));
    assert(!vos_consent_inspect(&queue, 1, &selected));
    assert(selected.request_id == 99);
    assert(!vos_consent_submit(&queue, 1, 0, 8));
    assert(vos_consent_submit(&queue, 1, 1, 7));
    assert(!vos_consent_submit(&queue, 1, 1, 9));
    assert(vos_consent_submit(&queue, 1, 2, 10));
    assert(!vos_consent_submit(&queue, 1, 2, 11));

    assert(vos_consent_inspect(&queue, 0, &first));
    assert(first.principal == 0 && first.request_id == 7);
    assert(vos_consent_inspect(&queue, 1, &second));
    assert(second.principal == 1 && second.request_id == 7);
    assert(vos_consent_select(&queue, 1, 2, first.handle, &selected));
    assert(selected.principal == 0 && selected.request_id == 7);
    assert(!vos_consent_select(&queue, 1, 2, second.handle, &selected));
    assert(!vos_consent_select(&queue, 1, 1, second.handle, &selected));
    assert(selected.principal == 0 && selected.request_id == 7);
    assert(!vos_consent_dismiss(&queue, first.handle));
    assert(vos_consent_submit(&queue, 1, 2, 11));
    assert(!vos_consent_dismiss(&queue, first.handle));
    assert(vos_consent_dismiss(&queue, second.handle));
    assert(vos_consent_dismiss_all(&queue, 1));
    for (size_t slot = 0; slot < policy.device.pending; ++slot) {
        assert(!vos_consent_inspect(&queue, slot, &selected));
    }
    assert(!vos_consent_submit(&queue, 1, 0, 12));
}

static void rate_and_restart(void)
{
    struct vos_consent_policy rate_policy = policy;
    rate_policy.device.attempts = 6;
    rate_policy.domains[0].attempts = 4;
    rate_policy.principals[0].limit.attempts = 2;
    struct vos_consent_queue queue;
    struct vos_consent_request old;
    struct vos_consent_request fresh;
    assert(vos_consent_init(&queue, &rate_policy, 10, 4));
    assert(vos_consent_submit(&queue, 10, 0, 7));
    assert(vos_consent_submit(&queue, 10, 0, 7));
    assert(!vos_consent_submit(&queue, 10, 0, 7));
    assert(vos_consent_submit(&queue, 10, 1, 8));
    assert(vos_consent_submit(&queue, 10, 1, 8));
    assert(!vos_consent_submit(&queue, 10, 1, 8));
    assert(vos_consent_submit(&queue, 10, 2, 9));
    assert(vos_consent_submit(&queue, 10, 2, 9));
    assert(!vos_consent_submit(&queue, 10, 2, 9));
    assert(vos_consent_inspect(&queue, 0, &old));

    assert(!vos_consent_restart(&queue, 10));
    assert(!vos_consent_restart(&queue, 9));
    assert(vos_consent_restart(&queue, 11));
    assert(!vos_consent_inspect(&queue, 0, &fresh));
    assert(!vos_consent_submit(&queue, 11, 2, 9));
    assert(!vos_consent_advance_interval(&queue, 4));
    assert(!vos_consent_advance_interval(&queue, 3));
    assert(vos_consent_advance_interval(&queue, 5));
    assert(!vos_consent_submit(&queue, 10, 0, 7));
    assert(vos_consent_submit(&queue, 11, 0, 7));
    assert(vos_consent_advance_interval(&queue, 6));
    assert(vos_consent_inspect(&queue, 0, &fresh));
    assert(fresh.handle.serial == old.handle.serial);
    assert(!vos_consent_dismiss(&queue, old.handle));
    assert(!vos_consent_dismiss_all(&queue, 10));
    struct vos_consent_request selected = {.request_id = 99};
    assert(!vos_consent_select(&queue, 10, 1, fresh.handle, &selected));
    assert(!vos_consent_select(&queue, 11, 1, old.handle, &selected));
    assert(!vos_consent_select(&queue, 11, 1, fresh.handle, &selected));
    assert(selected.request_id == 99);
    assert(vos_consent_select(&queue, 11, 2, fresh.handle, &selected));
    assert(!vos_consent_inspect(&queue, 0, &fresh));
}

static void configuration_and_exhaustion(void)
{
    struct vos_consent_policy invalid = policy;
    struct vos_consent_queue queue;
    assert(!vos_consent_init(&queue, &policy, 0, 0));
    invalid.device.pending = VOS_CONSENT_SLOTS + 1;
    assert(!vos_consent_init(&queue, &invalid, 1, 0));
    invalid = policy;
    invalid.principals[0].domain = policy.domain_count;
    assert(!vos_consent_init(&queue, &invalid, 1, 0));
    invalid = policy;
    invalid.domains[0].attempts = policy.device.attempts + 1;
    assert(!vos_consent_init(&queue, &invalid, 1, 0));
    assert(vos_consent_init(&queue, &policy, UINT64_MAX, UINT64_MAX));
    queue.last_serial = UINT64_MAX - 1;
    assert(vos_consent_submit(&queue, UINT64_MAX, 0, 7));
    assert(!vos_consent_submit(&queue, UINT64_MAX, 1, 8));
    assert(!vos_consent_restart(&queue, 0));
    assert(!vos_consent_advance_interval(&queue, 0));
}

int main(void)
{
    pending_and_holder_service();
    rate_and_restart();
    configuration_and_exhaustion();
    puts("consent_queue: ok");
    return 0;
}
