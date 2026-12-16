/* SPDX-License-Identifier: Apache-2.0 */
#ifndef VOS_CONSENT_QUEUE_H
#define VOS_CONSENT_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VOS_CONSENT_SLOTS 32u
#define VOS_CONSENT_PRINCIPALS 16u
#define VOS_CONSENT_DOMAINS 8u

struct vos_consent_limit {
    size_t pending;
    size_t attempts;
};

struct vos_consent_principal {
    size_t domain;
    struct vos_consent_limit limit;
};

struct vos_consent_policy {
    struct vos_consent_limit device;
    size_t principal_count;
    size_t domain_count;
    struct vos_consent_principal principals[VOS_CONSENT_PRINCIPALS];
    struct vos_consent_limit domains[VOS_CONSENT_DOMAINS];
};

struct vos_consent_handle {
    uint64_t generation;
    uint64_t serial;
};

struct vos_consent_request {
    struct vos_consent_handle handle;
    size_t principal;
    uint64_t request_id;
};

struct vos_consent_usage {
    size_t device;
    size_t principals[VOS_CONSENT_PRINCIPALS];
    size_t domains[VOS_CONSENT_DOMAINS];
};

struct vos_consent_queue {
    struct vos_consent_policy policy;
    struct vos_consent_usage attempts;
    struct vos_consent_request slots[VOS_CONSENT_SLOTS];
    uint64_t generation;
    uint64_t interval;
    uint64_t last_serial;
    uint64_t last_review;
};

bool vos_consent_init(struct vos_consent_queue *queue,
                      const struct vos_consent_policy *policy,
                      uint64_t generation, uint64_t interval);
bool vos_consent_advance_interval(struct vos_consent_queue *queue,
                                  uint64_t interval);
bool vos_consent_restart(struct vos_consent_queue *queue, uint64_t generation);

/* The ingress adapter supplies the authenticated principal and request identity. */
bool vos_consent_submit(struct vos_consent_queue *queue, uint64_t generation,
                        size_t principal, uint64_t request_id);

/* These entry points require the holder's reserved trusted service. */
bool vos_consent_inspect(const struct vos_consent_queue *queue, size_t slot,
                         struct vos_consent_request *request);
bool vos_consent_select(struct vos_consent_queue *queue, uint64_t action_generation,
                        uint64_t action_serial, struct vos_consent_handle handle,
                        struct vos_consent_request *request);
bool vos_consent_dismiss(struct vos_consent_queue *queue,
                         struct vos_consent_handle handle);
bool vos_consent_dismiss_all(struct vos_consent_queue *queue,
                             uint64_t generation);

#endif
