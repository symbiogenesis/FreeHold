// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_RASTER_EXPORT_H
#define VOS_RASTER_EXPORT_H

#include "vos_consent_queue.h"

#define VOS_RASTER_EDGE 64u
#define VOS_RASTER_BYTES (3u * VOS_RASTER_EDGE * VOS_RASTER_EDGE)
#define VOS_RASTER_WIRE (18u + VOS_RASTER_BYTES)

struct vos_crop {
    size_t left;
    size_t top;
    size_t width;
    size_t height;
};

struct vos_raster {
    size_t width;
    size_t height;
    uint8_t rgb[VOS_RASTER_BYTES];
};

struct vos_raster_binding {
    struct vos_consent_request request;
    uint64_t session;
    uint64_t snapshot;
    uint64_t recipient;
    uint64_t destination;
    size_t ceiling;
};

struct vos_raster_review {
    struct vos_raster_binding binding;
    struct vos_raster pixels;
};

/* Private, initially zero, single-owner storage. No external handles to its fields. */
struct vos_raster_service {
    bool pending;
    struct vos_raster_review frozen;
};

/* All buffers are disjoint. The containment boundary receives no grant state. */
bool vos_raster_project(const uint8_t *source, size_t length, struct vos_crop crop,
                        struct vos_raster *pixels);

/* Serialized trusted service. The adapter binds the selected request to the
 * snapshot and endpoint. The holder inspects the entire returned preview. */
bool vos_raster_select(struct vos_raster_service *service, struct vos_consent_queue *queue,
                       uint64_t action, const struct vos_raster_binding *binding,
                       const struct vos_raster *pixels, struct vos_raster_review *preview);

void vos_raster_cancel(struct vos_raster_service *service);

/* A trusted adapter resolves the destination independently of the request.
 * The authority names this exact disjoint buffer through the entire call. */
struct vos_raster_endpoint {
    struct vos_raster_binding authority;
    uint8_t *output;
    size_t capacity;
};

/* Only the trusted confirmation path can call this. A nonzero return is the
 * byte extent released to the resolved endpoint. Every attempt consumes the
 * pending review, including an uncertain delivery. */
size_t vos_raster_confirm(struct vos_raster_service *service,
                          const struct vos_consent_queue *queue,
                          const struct vos_raster_review *approved,
                          const struct vos_raster_binding *live,
                          const struct vos_raster_endpoint *endpoint);

#endif
