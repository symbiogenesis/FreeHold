// SPDX-License-Identifier: Apache-2.0
#include "vos_raster_export.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Clang trace-pc-guard instruments only the projector and trusted service
 * translation unit. The two executions share the same loaded code. */
enum { TRACE_LIMIT = 4096 };
struct observation {
    uint32_t edges[TRACE_LIMIT];
    size_t count;
    uint8_t wire[21];
};

static struct observation *active;

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop)
{
    if (start != stop && *start == 0) {
        uint32_t next = 1;
        for (uint32_t *p = start; p != stop; ++p) {
            *p = next++;
        }
    }
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
    if (active != NULL) {
        if (*guard == 0 || active->count == TRACE_LIMIT) {
            fputs("invalid branch observation\n", stderr);
            exit(2);
        }
        active->edges[active->count++] = *guard;
    }
}

static bool capture(uint8_t metadata, struct observation *trace)
{
    const uint8_t source[] = {
        1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 32, 40,
        metadata, 5, 4, 3, 255
    };
    const struct vos_consent_policy policy = {
        .device = {1, 4}, .principal_count = 2, .domain_count = 1,
        .principals = {{0, {1, 4}}, {0, {1, 4}}}, .domains = {{1, 4}}
    };
    struct vos_consent_queue queue = {0};
    struct vos_raster_binding binding = {
        .session = 11, .snapshot = 31, .recipient = 41, .destination = 42,
        .ceiling = sizeof trace->wire
    };
    if (!vos_consent_init(&queue, &policy, 7, 1) ||
        !vos_consent_submit(&queue, 7, 1, 71) ||
        !vos_consent_inspect(&queue, 0, &binding.request)) {
        return false;
    }
    const struct vos_raster_endpoint endpoint = {
        .authority = binding, .output = trace->wire, .capacity = sizeof trace->wire
    };
    const struct vos_crop crop = {.width = 1, .height = 1};
    struct vos_raster pixels = {0};
    struct vos_raster_service service = {0};
    struct vos_raster_review preview = {0};
    active = trace;
    const bool ok = vos_raster_project(source, sizeof source, crop, &pixels) &&
                    vos_raster_select(&service, &queue, 1, &binding, &pixels, &preview) &&
                    vos_raster_confirm(&service, &queue, &preview, &binding, &endpoint)
                        == sizeof trace->wire;
    active = NULL;
    return ok && !service.pending && trace->count != 0;
}

int main(void)
{
    struct observation first = {0};
    struct observation second = {0};
    if (!capture(0, &first) || !capture(1, &second) ||
        memcmp(first.wire, second.wire, sizeof first.wire) != 0) {
        fputs("missing or different release\n", stderr);
        return 2;
    }
    if (first.count != second.count ||
        memcmp(first.edges, second.edges, first.count * sizeof first.edges[0]) != 0) {
        fputs("hidden input changed branch trace\n", stderr);
        return 1;
    }
    return 0;
}
