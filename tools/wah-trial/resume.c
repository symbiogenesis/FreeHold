// SPDX-License-Identifier: Apache-2.0
// [Host import replay](../../docs/implementation/contracts/wasm-execution.md#host-import-replay)
#include <stdio.h>
#include <stdlib.h>

#define REQUIRE(test) do { \
    if (!(test)) { \
        fprintf(stderr, "trial failed at line %d: %s\n", __LINE__, #test); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

#define WAH_IMPLEMENTATION
#define WAH_FORCE_PORTABLE
#define WAH_FORCE_SWITCH
#define WAH_NO_THREADS
#define WAH_CHECK_LOWERED
#define WAH_ASSERT(test) REQUIRE(test)
#include <wah.h>

// Keep one struct on the operand stack and pass a second one to the host.
static const uint8_t guest[] = {
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    1, 15, 3, 0x5f, 1, 0x7f, 0,          // struct (field i32)
    0x60, 2, 0x7f, 0x6f, 1, 0x7f,        // (i32, externref) -> i32
    0x60, 0, 1, 0x7f,                    // () -> i32
    2, 7, 1, 1, 'h', 1, 'p', 0, 1,       // import h.p
    3, 2, 1, 2,                          // function 1
    10, 31, 1, 29, 1, 1, 0x7f,           // code, one i32 local
    0x41, 40, 0xfb, 0, 0,                // i32.const 40, struct.new 0
    0x41, 7,                             // i32.const 7
    0x41, 3, 0xfb, 0, 0, 0xfb, 0x1b,     // i32.const 3, struct.new 0, extern.convert_any
    0x10, 0, 0x21, 0,                    // call 0, local.set 0
    0xfb, 2, 0, 0, 0x20, 0, 0x6a, 0x0b,  // struct.get 0 0, local.get 0, i32.add, end
};

// The pinned internal checker returns an explicit verdict, including on error.
static wah_error_t check_body(const wah_module_t *module, const wah_code_body_t *body)
{
    const wah_func_type_t *type = &module->types[module->function_type_indices[0]];
    return wah_check_lowered_code(module, &body->parsed_code, type, body,
                                  body->max_stack_depth, WAH_TYPE_BOT);
}

static void check_maps(const wah_module_t *module)
{
    REQUIRE(module->code_count == 1);
    const wah_code_body_t *body = &module->code_bodies[0];
    REQUIRE(check_body(module, body) == WAH_OK);
    wah_code_body_t missing = *body;
    REQUIRE(missing.parsed_code.poll_count > 0);
    missing.parsed_code.poll_ref_tops = calloc(missing.parsed_code.poll_count, sizeof(uint32_t));
    REQUIRE(missing.parsed_code.poll_ref_tops != NULL);
    REQUIRE(check_body(module, &missing) == WAH_ERROR_VALIDATION_FAILED);
    free(missing.parsed_code.poll_ref_tops);
}

struct request {
    unsigned calls;
    unsigned effects;
    void *pin;
};

static void poll_import(wah_call_context_t *call, void *data)
{
    struct request *request = data;
    REQUIRE(wah_param_i32(call, 0) == 7);
    ++request->calls;
    if (!request->pin) {
        request->pin = wah_param_pinned_ref(call, 1);
        REQUIRE(request->pin != NULL);
        ++request->effects;
        wah_suspend(call);
        return;
    }
    wah_result_i32(call, 0, 2);
}

static void collect(wah_exec_context_t *ctx, uint32_t live)
{
    wah_gc_step(ctx);
    wah_gc_heap_stats_t stats;
    wah_gc_heap_stats(ctx, &stats);
    REQUIRE(stats.phase == WAH_GC_PHASE_IDLE && stats.object_count == live);
}

enum path { COMPLETE, CANCEL, EXHAUST };

static void exercise(const wah_module_t *module, enum path path)
{
    struct request request = {0};
    wah_module_t host;
    REQUIRE(wah_new_module(&host, NULL) == WAH_OK);
    REQUIRE(wah_export_func(&host, "p", "fn (i32, externref) -> i32",
                            poll_import, &request, NULL) == WAH_OK);
    const wah_exec_options_t options = {.limits.no_memory_bytes = path == EXHAUST};
    wah_exec_context_t ctx;
    REQUIRE(wah_new_exec_context(&ctx, module, &options) == WAH_OK);
    REQUIRE(wah_link_module(&ctx, "h", &host) == WAH_OK);
    REQUIRE(wah_instantiate(&ctx) == WAH_OK);
    REQUIRE(wah_start(&ctx, 1, NULL, 0) == WAH_OK);
    if (path == EXHAUST) {
        REQUIRE(wah_resume(&ctx) == WAH_ERROR_OUT_OF_MEMORY);
        REQUIRE(request.calls == 0 && request.effects == 0);
        wah_cancel(&ctx);
    } else {
        REQUIRE(wah_resume(&ctx) == WAH_STATUS_YIELDED);
        REQUIRE(wah_is_suspended(&ctx) && request.pin != NULL);
        REQUIRE(request.calls == 1 && request.effects == 1);
        collect(&ctx, 2);
        if (path == CANCEL) {
            wah_cancel(&ctx);
            REQUIRE(wah_resume(&ctx) == WAH_ERROR_MISUSE);
            REQUIRE(request.calls == 1);
        } else {
            REQUIRE(wah_resume(&ctx) == WAH_OK);
            wah_value_t result;
            uint32_t count = 0;
            REQUIRE(wah_finish(&ctx, &result, 1, &count) == WAH_OK);
            REQUIRE(count == 1 && result.i32 == 42);
            REQUIRE(request.calls == 2);
        }
        REQUIRE(request.effects == 1);
        collect(&ctx, 1);
        REQUIRE(wah_unpin_ref(&ctx, request.pin) == WAH_OK);
        collect(&ctx, 0);
        REQUIRE(wah_unpin_ref(&ctx, request.pin) == WAH_ERROR_MISUSE);
    }
    REQUIRE(wah_exec_state(&ctx) == WAH_EXEC_READY);
    wah_free_exec_context(&ctx);
    wah_free_module(&host);
}

int main(void)
{
    const wah_parse_options_t options = {.features = WAH_FEATURE_WASM_V3, .disable_jit = true};
    wah_module_t module;
    REQUIRE(wah_parse_module(&module, guest, sizeof(guest), &options) == WAH_OK);
    check_maps(&module);
    exercise(&module, COMPLETE);
    exercise(&module, CANCEL);
    exercise(&module, EXHAUST);
    wah_free_module(&module);
    puts("PASS: root map, suspended collection, single effect, cancellation, allocation refusal");
    return EXIT_SUCCESS;
}
