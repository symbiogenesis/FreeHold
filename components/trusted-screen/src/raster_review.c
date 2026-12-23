// SPDX-License-Identifier: Apache-2.0
#include "vos_raster_review.h"

void vos_review_cancel(struct vos_review_gate *gate)
{
    vos_raster_cancel(&gate->service);
    gate->phase = VOS_WAIT_FRAME;
}

bool vos_review_begin(struct vos_review_gate *gate, struct vos_consent_queue *queue,
                      const struct vos_review_policy *policy, uint64_t now, uint64_t action,
                      const struct vos_raster_binding *binding, const struct vos_raster *pixels,
                      struct vos_raster_review *preview)
{
    vos_review_cancel(gate);
    if (policy->panel == 0 || policy->layout == 0 || policy->approve == 0 ||
        policy->quiet == 0 || policy->dwell == 0 || policy->quiet >= policy->timeout ||
        policy->dwell >= policy->timeout - policy->quiet || policy->timeout > UINT64_MAX - now) {
        *preview = (struct vos_raster_review){0};
        return false;
    }
    gate->policy = *policy;
    gate->action = action;
    gate->last_tick = now;
    gate->deadline = now + policy->timeout;
    gate->sequence = 0;
    return vos_raster_select(&gate->service, queue, action, binding, pixels, preview);
}

static bool same_terms(const struct vos_raster_binding *a, const struct vos_raster_binding *b)
{
    return a->request.handle.generation == b->request.handle.generation &&
           a->request.handle.serial == b->request.handle.serial &&
           a->request.request_id == b->request.request_id &&
           a->request.principal == b->request.principal &&
           a->session == b->session && a->snapshot == b->snapshot &&
           a->recipient == b->recipient && a->destination == b->destination &&
           a->ceiling == b->ceiling;
}

static bool matches(const struct vos_raster_review *frozen, const struct vos_raster_review *seen)
{
    if (seen == NULL || !same_terms(&frozen->binding, &seen->binding) ||
        frozen->pixels.width != seen->pixels.width || frozen->pixels.height != seen->pixels.height) {
        return false;
    }
    const size_t count = 3 * frozen->pixels.width * frozen->pixels.height;
    uint8_t difference = 0;
    for (size_t i = 0; i < count; ++i) {
        difference |= frozen->pixels.rgb[i] ^ seen->pixels.rgb[i];
    }
    return difference == 0;
}

size_t vos_review_step(struct vos_review_gate *gate, const struct vos_consent_queue *queue,
                       const struct vos_review_event *event, const struct vos_raster_binding *live,
                       const struct vos_raster_endpoint *endpoint)
{
    const struct vos_review_policy *policy = &gate->policy;
    const struct vos_raster_review *frozen = &gate->service.frozen;
    if (!gate->service.pending || !event->latched || !event->continuous ||
        event->panel != policy->panel || event->layout != policy->layout ||
        gate->sequence == UINT64_MAX || event->sequence != gate->sequence + 1 ||
        event->tick < gate->last_tick || event->tick >= gate->deadline ||
        queue->generation != frozen->binding.request.handle.generation ||
        queue->last_review != gate->action || !same_terms(&frozen->binding, live) ||
        !matches(frozen, event->review)) {
        vos_review_cancel(gate);
        return 0;
    }
    gate->sequence = event->sequence;
    gate->last_tick = event->tick;
    if (event->signal == VOS_REVIEW_PRESENTED && gate->phase == VOS_WAIT_FRAME) {
        gate->phase = VOS_WAIT_NEUTRAL;
        return 0;
    }
    if (event->signal < VOS_REVIEW_NEUTRAL || event->signal > VOS_REVIEW_AMBIGUOUS) {
        vos_review_cancel(gate);
        return 0;
    }
    if (gate->phase == VOS_WAIT_FRAME) {
        return 0;
    }

    const bool approve = event->control == policy->approve;
    if (event->signal == VOS_REVIEW_DOWN && approve && gate->phase == VOS_QUIET &&
        event->tick - gate->since >= policy->quiet) {
        gate->phase = VOS_PRESSED;
        gate->since = event->tick;
    } else if (event->signal == VOS_REVIEW_UP && approve && gate->phase == VOS_PRESSED &&
               event->tick - gate->since >= policy->dwell) {
        gate->phase = VOS_WAIT_FRAME;
        return vos_raster_confirm(&gate->service, queue, event->review, live, endpoint);
    } else if (event->signal == VOS_REVIEW_NEUTRAL || event->signal == VOS_REVIEW_UP) {
        if (gate->phase != VOS_QUIET || event->signal == VOS_REVIEW_UP) {
            gate->since = event->tick;
        }
        gate->phase = VOS_QUIET;
    } else if (event->signal != VOS_REVIEW_HELD || !approve || gate->phase != VOS_PRESSED) {
        gate->phase = VOS_WAIT_NEUTRAL;
    }
    return 0;
}
