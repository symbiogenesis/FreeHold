// SPDX-License-Identifier: Apache-2.0
#include "vos_raster_export.h"
#include "raster_vectors.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "raster check failed: %s at %d\n", #expr, __LINE__); \
    exit(1); \
} } while (0)

static const struct vos_consent_policy policy = {
    .device = {1, 4}, .principal_count = 2, .domain_count = 1,
    .principals = {{0, {1, 4}}, {0, {1, 4}}}, .domains = {{1, 4}}
};

static struct vos_raster_binding submit(struct vos_consent_queue *queue)
{
    struct vos_raster_binding binding = {
        .session = 11, .snapshot = 31, .recipient = 41, .destination = 42,
        .ceiling = VOS_RASTER_WIRE
    };
    CHECK(vos_consent_submit(queue, queue->generation, 1, 71));
    CHECK(vos_consent_inspect(queue, 0, &binding.request));
    return binding;
}

static size_t read_word(FILE *file)
{
    const int low = fgetc(file);
    const int high = fgetc(file);
    CHECK(low >= 0 && high >= 0);
    return (size_t)low + 256u * (size_t)high;
}

static void vector(FILE *file)
{
    uint8_t source[18000];
    uint8_t wire[VOS_RASTER_WIRE + 1];
    uint8_t expected[VOS_RASTER_WIRE];
    uint8_t rgb[VOS_RASTER_BYTES];
    const size_t length = read_word(file);
    const size_t result = read_word(file);
    struct vos_crop crop = {0};
    crop.left = read_word(file);
    crop.top = read_word(file);
    crop.width = read_word(file);
    crop.height = read_word(file);
    CHECK(length <= sizeof source && result <= sizeof expected);
    CHECK(fread(source, 1, length, file) == length);
    struct vos_raster pixels = {.width = 1, .height = 1};
    const bool valid = vos_raster_project(source, length, crop, &pixels);
    CHECK(valid == (result != 0));
    if (!valid) {
        CHECK(pixels.width == 0 && pixels.height == 0);
        return;
    }
    CHECK(result == 18 + 3 * crop.width * crop.height);
    CHECK(fread(rgb, 1, result - 18, file) == result - 18);
    CHECK(fread(expected, 1, result, file) == result);
    CHECK(pixels.width == crop.width && pixels.height == crop.height);
    CHECK(memcmp(pixels.rgb, rgb, result - 18) == 0);
    struct vos_consent_queue queue = {0};
    CHECK(vos_consent_init(&queue, &policy, 7, 1));
    struct vos_raster_binding binding = submit(&queue);
    binding.ceiling = result;
    struct vos_raster_service service = {0};
    struct vos_raster_review preview = {0};
    CHECK(vos_raster_select(&service, &queue, 1, &binding, &pixels, &preview));
    CHECK(preview.pixels.width == crop.width && preview.pixels.height == crop.height);
    CHECK(memcmp(preview.pixels.rgb, rgb, result - 18) == 0);
    memset(source, 0xff, sizeof source);
    memset(&pixels, 0, sizeof pixels);
    memset(wire, 0xa5, sizeof wire);
    const struct vos_raster_endpoint endpoint = {
        .authority = binding, .output = wire, .capacity = result
    };
    CHECK(vos_raster_confirm(&service, &queue, &preview, &binding, &endpoint) == result);
    CHECK(memcmp(wire, expected, result) == 0 && wire[result] == 0xa5);
    /* A missing remote acknowledgement must never reopen the grant. */
    CHECK(!service.pending);
    CHECK(vos_raster_confirm(&service, &queue, &preview, &binding, &endpoint) == 0);
}

static void refusals(void)
{
    const struct vos_raster pixels = {.width = 1, .height = 1, .rgb = {3, 4, 5}};
    for (unsigned int test = 0; test < 29; ++test) {
        struct vos_consent_queue queue = {0};
        CHECK(vos_consent_init(&queue, &policy, 7, 1));
        struct vos_raster_binding binding = submit(&queue);
        struct vos_raster_service service = {0};
        struct vos_raster_review preview = {0};
        uint8_t out[21] = {0};
        size_t capacity = sizeof out;
        if (test == 0 || test == 1) {
            if (test == 0) {
                binding.request.principal = 0;
            } else {
                binding.ceiling = 20;
            }
            CHECK(!vos_raster_select(&service, &queue, 1, &binding, &pixels, &preview));
            CHECK(!service.pending && preview.pixels.width == 0);
            continue;
        }
        CHECK(vos_raster_select(&service, &queue, 1, &binding, &pixels, &preview));
        const struct vos_raster_review original = preview;
        switch (test) {
        case 2: ++binding.recipient; break;
        case 3: ++binding.session; break;
        case 4: ++binding.snapshot; break;
        case 5: ++binding.destination; break;
        case 6: --binding.ceiling; break;
        case 7: ++binding.request.request_id; break;
        case 8: --binding.request.principal; break;
        case 9: ++binding.request.handle.serial; break;
        case 10: ++binding.request.handle.generation; break;
        case 11: preview.pixels.rgb[2] ^= 1; break;
        case 12: ++preview.pixels.width; break;
        case 13: ++preview.binding.recipient; break;
        case 14: vos_raster_cancel(&service); break;
        case 15: CHECK(vos_consent_restart(&queue, 8)); break;
        case 16: --capacity; break;
        case 17: {
            binding = submit(&queue);
            struct vos_raster_review next = {0};
            CHECK(vos_raster_select(&service, &queue, 2, &binding, &pixels, &next));
            break;
        }
        case 18:
            ++binding.recipient;
            ++preview.binding.recipient;
            break;
        case 19: ++preview.pixels.height; break;
        }
        struct vos_raster_endpoint endpoint = {
            .authority = binding, .output = out, .capacity = capacity
        };
        /* Keep the approved and live requests unchanged. Substitute only
         * the adapter's resolution of the output buffer. */
        switch (test) {
        case 20: ++endpoint.authority.recipient; break;
        case 21: ++endpoint.authority.session; break;
        case 22: ++endpoint.authority.snapshot; break;
        case 23: ++endpoint.authority.destination; break;
        case 24: ++endpoint.authority.ceiling; break;
        case 25: ++endpoint.authority.request.request_id; break;
        case 26: --endpoint.authority.request.principal; break;
        case 27: ++endpoint.authority.request.handle.serial; break;
        case 28: ++endpoint.authority.request.handle.generation; break;
        }
        CHECK(vos_raster_confirm(&service, &queue, &preview, &binding, &endpoint) == 0);
        CHECK(!service.pending);
        endpoint.authority = original.binding;
        endpoint.capacity = sizeof out;
        CHECK(vos_raster_confirm(&service, &queue, &original, &original.binding, &endpoint) == 0);
        for (size_t i = 0; i < sizeof out; ++i) {
            CHECK(out[i] == 0);
        }
    }
}

int main(void)
{
    FILE *file = fopen(RASTER_CASES, "rb");
    CHECK(file != NULL);
    for (size_t i = 0; i < RASTER_COUNT; ++i) {
        vector(file);
    }
    CHECK(fgetc(file) == EOF && !ferror(file));
    CHECK(fclose(file) == 0);
    refusals();
    puts("raster_export: ok");
    return 0;
}
