/* SPDX-License-Identifier: Apache-2.0 */
#include "vos_consent_queue.h"

static bool fits(struct vos_consent_limit limit, struct vos_consent_limit parent)
{
    return limit.pending > 0 && limit.pending <= parent.pending &&
           limit.attempts > 0 && limit.attempts <= parent.attempts;
}

bool vos_consent_init(struct vos_consent_queue *queue,
                      const struct vos_consent_policy *policy,
                      uint64_t generation, uint64_t interval)
{
    if (generation == 0 || policy->principal_count == 0 ||
        policy->principal_count > VOS_CONSENT_PRINCIPALS ||
        policy->domain_count == 0 || policy->domain_count > VOS_CONSENT_DOMAINS ||
        !fits(policy->device, (struct vos_consent_limit){VOS_CONSENT_SLOTS, SIZE_MAX})) {
        return false;
    }
    for (size_t domain = 0; domain < policy->domain_count; ++domain) {
        if (!fits(policy->domains[domain], policy->device)) {
            return false;
        }
    }
    for (size_t principal = 0; principal < policy->principal_count; ++principal) {
        const struct vos_consent_principal row = policy->principals[principal];
        if (row.domain >= policy->domain_count ||
            !fits(row.limit, policy->domains[row.domain])) {
            return false;
        }
    }
    *queue = (struct vos_consent_queue){
        .policy = *policy,
        .generation = generation,
        .interval = interval,
    };
    return true;
}

bool vos_consent_advance_interval(struct vos_consent_queue *queue, uint64_t interval)
{
    if (interval <= queue->interval) {
        return false;
    }
    queue->interval = interval;
    queue->attempts = (struct vos_consent_usage){0};
    return true;
}

static void clear_pending(struct vos_consent_queue *queue)
{
    for (size_t slot = 0; slot < queue->policy.device.pending; ++slot) {
        queue->slots[slot] = (struct vos_consent_request){0};
    }
}

bool vos_consent_restart(struct vos_consent_queue *queue, uint64_t generation)
{
    if (generation <= queue->generation) {
        return false;
    }
    clear_pending(queue);
    queue->generation = generation;
    queue->last_serial = 0;
    queue->last_review = 0;
    return true;
}

bool vos_consent_submit(struct vos_consent_queue *queue, uint64_t generation,
                        size_t principal, uint64_t request_id)
{
    if (generation != queue->generation || principal >= queue->policy.principal_count ||
        request_id == 0) {
        return false;
    }
    const struct vos_consent_principal requester = queue->policy.principals[principal];
    const size_t domain = requester.domain;
    const struct vos_consent_limit device_limit = queue->policy.device;
    const struct vos_consent_limit domain_limit = queue->policy.domains[domain];
    if (queue->attempts.device >= device_limit.attempts ||
        queue->attempts.principals[principal] >= requester.limit.attempts ||
        queue->attempts.domains[domain] >= domain_limit.attempts) {
        return false;
    }
    ++queue->attempts.device;
    ++queue->attempts.principals[principal];
    ++queue->attempts.domains[domain];

    size_t free_slot = device_limit.pending;
    size_t principal_pending = 0;
    size_t domain_pending = 0;
    for (size_t slot = 0; slot < device_limit.pending; ++slot) {
        const struct vos_consent_request *entry = &queue->slots[slot];
        if (entry->handle.serial == 0) {
            if (free_slot == device_limit.pending) {
                free_slot = slot;
            }
            continue;
        }
        if (entry->principal == principal) {
            if (entry->request_id == request_id) {
                return true;
            }
            ++principal_pending;
        }
        if (queue->policy.principals[entry->principal].domain == domain) {
            ++domain_pending;
        }
    }
    if (free_slot == device_limit.pending || principal_pending >= requester.limit.pending ||
        domain_pending >= domain_limit.pending || queue->last_serial == UINT64_MAX) {
        return false;
    }
    queue->slots[free_slot] = (struct vos_consent_request){
        .handle = {.generation = generation, .serial = ++queue->last_serial},
        .principal = principal,
        .request_id = request_id,
    };
    return true;
}

bool vos_consent_inspect(const struct vos_consent_queue *queue, size_t slot,
                         struct vos_consent_request *request)
{
    if (slot >= queue->policy.device.pending || queue->slots[slot].handle.serial == 0) {
        return false;
    }
    *request = queue->slots[slot];
    return true;
}

static struct vos_consent_request *find_request(struct vos_consent_queue *queue,
                                               struct vos_consent_handle handle)
{
    if (handle.generation != queue->generation || handle.serial == 0) {
        return NULL;
    }
    for (size_t slot = 0; slot < queue->policy.device.pending; ++slot) {
        if (queue->slots[slot].handle.serial == handle.serial) {
            return &queue->slots[slot];
        }
    }
    return NULL;
}

bool vos_consent_select(struct vos_consent_queue *queue, uint64_t action_generation,
                        uint64_t action_serial, struct vos_consent_handle handle,
                        struct vos_consent_request *request)
{
    if (action_generation != queue->generation || action_serial <= queue->last_review) {
        return false;
    }
    queue->last_review = action_serial;
    struct vos_consent_request *entry = find_request(queue, handle);
    if (entry == NULL) {
        return false;
    }
    *request = *entry;
    *entry = (struct vos_consent_request){0};
    return true;
}

bool vos_consent_dismiss(struct vos_consent_queue *queue, struct vos_consent_handle handle)
{
    struct vos_consent_request *entry = find_request(queue, handle);
    if (entry == NULL) {
        return false;
    }
    *entry = (struct vos_consent_request){0};
    return true;
}

bool vos_consent_dismiss_all(struct vos_consent_queue *queue, uint64_t generation)
{
    if (generation != queue->generation) {
        return false;
    }
    clear_pending(queue);
    return true;
}
