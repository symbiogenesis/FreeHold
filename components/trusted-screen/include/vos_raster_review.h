// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_RASTER_REVIEW_H
#define VOS_RASTER_REVIEW_H

#include "vos_raster_export.h"

/* Fixed for one admitted input mode. Times are trusted ticks. */
struct vos_review_policy {
    uint64_t panel;
    uint64_t layout;
    uint64_t approve;
    uint64_t quiet;
    uint64_t dwell;
    uint64_t timeout;
};

enum vos_review_signal {
    VOS_REVIEW_ABORT,
    VOS_REVIEW_PRESENTED, /* One completion for the whole decision screen. */
    VOS_REVIEW_NEUTRAL,   /* All participating inputs are clear. */
    VOS_REVIEW_DOWN,
    VOS_REVIEW_HELD,
    VOS_REVIEW_UP,        /* Last contact lifted at this control. */
    VOS_REVIEW_AMBIGUOUS
};

/* Trusted observations, ordered from 1 per selection. The review identifies
 * the intended screen before completion and the observed screen thereafter.
 * Continuity covers the entire interval since the preceding observation. */
struct vos_review_event {
    const struct vos_raster_review *review;
    uint64_t panel;
    uint64_t layout;
    uint64_t sequence;
    uint64_t tick;
    bool latched;
    bool continuous;
    enum vos_review_signal signal;
    uint64_t control;
};

/* Private, initially zero, serialized storage. All arguments are disjoint. */
struct vos_review_gate {
    struct vos_raster_service service;
    struct vos_review_policy policy;
    uint64_t action;
    uint64_t deadline;
    uint64_t last_tick;
    uint64_t sequence;
    uint64_t since;
    enum { VOS_WAIT_FRAME, VOS_WAIT_NEUTRAL, VOS_QUIET, VOS_PRESSED } phase;
};

bool vos_review_begin(struct vos_review_gate *gate, struct vos_consent_queue *queue,
                      const struct vos_review_policy *policy, uint64_t now, uint64_t action,
                      const struct vos_raster_binding *binding, const struct vos_raster *pixels,
                      struct vos_raster_review *preview);

void vos_review_cancel(struct vos_review_gate *gate);

/* Only the confirming release can return a nonzero output extent. */
size_t vos_review_step(struct vos_review_gate *gate, const struct vos_consent_queue *queue,
                       const struct vos_review_event *event, const struct vos_raster_binding *live,
                       const struct vos_raster_endpoint *endpoint);

#endif
