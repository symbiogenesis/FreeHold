// SPDX-License-Identifier: Apache-2.0
#include "vos_raster_export.h"

static bool dimensions(size_t width, size_t height)
{
    return width > 0 && width <= VOS_RASTER_EDGE &&
           height > 0 && height <= VOS_RASTER_EDGE;
}

bool vos_raster_project(const uint8_t *source, size_t length, struct vos_crop crop,
                        struct vos_raster *pixels)
{
    *pixels = (struct vos_raster){0};
    if (length < 18 || source[2] != 2 || source[16] != 32 || (source[17] & 0xcfu) != 8) {
        return false;
    }
    for (size_t i = 1; i < 12; ++i) {
        if (i != 2 && source[i] != 0) {
            return false;
        }
    }
    const size_t width = source[12] + 256u * source[13];
    const size_t height = source[14] + 256u * source[15];
    if (!dimensions(width, height) || !dimensions(crop.width, crop.height) ||
        crop.width > width || crop.height > height ||
        crop.left > width - crop.width || crop.top > height - crop.height) {
        return false;
    }
    const size_t start = 18u + source[0];
    const size_t end = start + 4u * width * height;
    if (length < end || length - end > 256) {
        return false;
    }

    pixels->width = crop.width;
    pixels->height = crop.height;
    size_t cursor = 0;
    for (size_t row = crop.top; row < crop.top + crop.height; ++row) {
        const size_t y = (source[17] & 32u) != 0 ? row : height - 1 - row;
        for (size_t col = crop.left; col < crop.left + crop.width; ++col) {
            const size_t x = (source[17] & 16u) != 0 ? width - 1 - col : col;
            const uint8_t *bgra = &source[start + 4 * (width * y + x)];
            const uint32_t alpha = bgra[3];
            for (size_t c = 0; c < 3; ++c) {
                const uint32_t ink = (255u - bgra[2 - c]) * alpha;
                pixels->rgb[cursor++] = (uint8_t)(255u - (ink + 127u) / 255u);
            }
        }
    }
    return true;
}

static bool same_request(const struct vos_consent_request *a,
                         const struct vos_consent_request *b)
{
    return a->handle.generation == b->handle.generation &&
           a->handle.serial == b->handle.serial &&
           a->principal == b->principal && a->request_id == b->request_id;
}

static bool same_binding(const struct vos_raster_binding *a,
                         const struct vos_raster_binding *b)
{
    return same_request(&a->request, &b->request) && a->session == b->session &&
           a->snapshot == b->snapshot && a->recipient == b->recipient &&
           a->destination == b->destination && a->ceiling == b->ceiling;
}

void vos_raster_cancel(struct vos_raster_service *service)
{
    *service = (struct vos_raster_service){0};
}

bool vos_raster_select(struct vos_raster_service *service, struct vos_consent_queue *queue,
                       uint64_t action, const struct vos_raster_binding *binding,
                       const struct vos_raster *pixels, struct vos_raster_review *preview)
{
    *preview = (struct vos_raster_review){0};
    vos_raster_cancel(service);
    struct vos_consent_request selected = {0};
    const struct vos_consent_handle handle = binding->request.handle;
    if (!vos_consent_select(queue, handle.generation, action, handle, &selected) ||
        !same_request(&selected, &binding->request) ||
        !dimensions(pixels->width, pixels->height) ||
        binding->session == 0 || binding->snapshot == 0 ||
        binding->recipient == 0 || binding->destination == 0) {
        return false;
    }
    const size_t count = 3 * pixels->width * pixels->height;
    if (18 + count > binding->ceiling) {
        return false;
    }
    service->frozen.binding = *binding;
    service->frozen.pixels.width = pixels->width;
    service->frozen.pixels.height = pixels->height;
    for (size_t i = 0; i < count; ++i) {
        service->frozen.pixels.rgb[i] = pixels->rgb[i];
    }
    service->pending = true;
    *preview = service->frozen;
    return true;
}

static size_t encode(const struct vos_raster *pixels, uint8_t *out)
{
    const size_t count = 3 * pixels->width * pixels->height;
    for (size_t i = 0; i < 18; ++i) {
        out[i] = 0;
    }
    out[2] = 2;
    out[12] = (uint8_t)pixels->width;
    out[14] = (uint8_t)pixels->height;
    out[16] = 24;
    out[17] = 32;
    for (size_t i = 0; i < count; i += 3) {
        out[18 + i] = pixels->rgb[i + 2];
        out[19 + i] = pixels->rgb[i + 1];
        out[20 + i] = pixels->rgb[i];
    }
    return 18 + count;
}

size_t vos_raster_confirm(struct vos_raster_service *service,
                          const struct vos_consent_queue *queue,
                          const struct vos_raster_review *approved,
                          const struct vos_raster_binding *live,
                          const struct vos_raster_endpoint *endpoint)
{
    const struct vos_raster_review *review = &service->frozen;
    const struct vos_raster *pixels = &review->pixels;
    const bool pending = service->pending;
    service->pending = false;
    if (!pending || queue->generation != live->request.handle.generation ||
        !same_binding(&review->binding, &approved->binding) ||
        !same_binding(&review->binding, live) ||
        pixels->width != approved->pixels.width || pixels->height != approved->pixels.height ||
        !dimensions(pixels->width, pixels->height)) {
        vos_raster_cancel(service);
        return 0;
    }

    const size_t count = 3 * pixels->width * pixels->height;
    uint8_t difference = 0;
    for (size_t i = 0; i < count; ++i) {
        difference |= pixels->rgb[i] ^ approved->pixels.rgb[i];
    }
    size_t written = 0;
    if (difference == 0 && endpoint->capacity >= 18 + count && live->ceiling >= 18 + count &&
        same_binding(&endpoint->authority, live)) {
        written = encode(pixels, endpoint->output);
    }
    vos_raster_cancel(service);
    return written;
}
