// SPDX-License-Identifier: Apache-2.0
#define _DEFAULT_SOURCE
#include "resident_sweep.h"
#include "resident_write_guard.h"
#include "vos_crypto_core.h"
#include "vos_storage_typed_pio.h"
#include "vos_storage_wire.h"

#include <stdio.h>
#include <string.h>

#ifdef VOS_STORAGE_FIXED_TYPED_PIO
#define VERIFY_EXACT VOS_RESIDENT_EXACT
#define VERIFY_RETAINED VOS_RESIDENT_RETAINED
#else
#define VERIFY_EXACT vos_storage_typed_verify_resident_pio
#define VERIFY_RETAINED vos_storage_typed_verify_retained_pio
#endif

#define REQUIRE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "typed device control failed at line %d: %s\n", __LINE__, #condition); \
        return 0; \
    } \
} while (0)

enum { BLOCK = 128, VOLUME = 32 * BLOCK };

static const struct vos_storage_typed_device_profile profile = {
    .block_bytes = BLOCK,
    .block_count = 64u,
    .stores = {
        {
            .domain_id = 0x0123456789abcdef,
            .first_block = 0u, .block_count = 32u,
            .geometry = {.fan = 2u, .arena_nodes = 4u, .block_bytes = 320u},
            .limits = {.depth_limit = 2u, .visit_limit = 8u},
            .redo_frames = 3u, .fresh_keys = 2u, .retained_roots = 1u,
            .dead_entries = 1u, .extent_bytes = BLOCK
        },
        {
            .domain_id = 0xfedcba9876543210,
            .first_block = 32u, .block_count = 32u,
            .geometry = {.fan = 2u, .arena_nodes = 4u, .block_bytes = 320u},
            .limits = {.depth_limit = 2u, .visit_limit = 8u},
            .redo_frames = 3u, .fresh_keys = 2u, .retained_roots = 1u,
            .dead_entries = 1u, .extent_bytes = BLOCK
        }
    }
};

static const uint8_t payload[] = "same extent bytes in both typed stores";
static const uint8_t replacement[sizeof(payload)] = "replacement extent at another block";
static const uint8_t master_key[32] = {0x57, 0x19, 0x0e};
static struct vos_crypto_core crypto;
static struct vos_storage_typed_medium reopened_medium;
static struct vos_storage_typed_store reopened_store;
static struct vos_storage_typed_device_layout layouts[VOS_STORAGE_TYPED_DEVICE_STORES];

struct capture {
    uint32_t index;
    uint32_t crypto_slot;
    struct vos_crypto_core *prefix_crypto;
    uint64_t acknowledged;
    uint64_t newest;
    uint64_t last_reopened;
    uint64_t last_seal;
    uint32_t expect_seal;
    uint32_t seal_boundaries;
    uint32_t changed_blocks;
    uint32_t last_flushed_writes;
    uint32_t reads;
    uint32_t flushes;
    uint32_t fail_write_ack;
    uint32_t fail_read_ack_at;
    uint32_t fail_flush;
    uint64_t replaced_at;
    uint64_t deleted_at;
    struct vos_storage_typed_pio pio;
    struct vos_storage_typed_key key;
    uint8_t extents[4 * BLOCK];
    uint8_t durable[VOLUME];
    uint8_t snapshot[VOLUME];
    uint8_t encoded[VOLUME];
    uint8_t committed_redo[VOLUME];
};

static struct capture captures[VOS_STORAGE_TYPED_DEVICE_STORES];
static struct vos_storage_typed_medium media[VOS_STORAGE_TYPED_DEVICE_STORES];
static struct vos_storage_typed_store stores[VOS_STORAGE_TYPED_DEVICE_STORES];

static int layout_controls(void)
{
    REQUIRE(vos_storage_typed_plan_device(&profile, BLOCK, 64u, layouts));
    const struct vos_storage_typed_device_span expected[] = {
        {0u, 1u}, {1u, 1u}, {2u, 4u}, {6u, 4u}, {10u, 10u}, {20u, 11u}, {31u, 1u}
    };
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        const struct vos_storage_typed_device_layout *layout = &layouts[i];
        const struct vos_storage_typed_device_span spans[] = {
            layout->nonce, layout->journal_state, layout->checkpoint, layout->fallback,
            layout->arena, layout->redo, layout->extents
        };
        for (size_t j = 0u; j < sizeof(expected) / sizeof(expected[0]); ++j) {
            REQUIRE(spans[j].first_block == expected[j].first_block &&
                    spans[j].block_count == expected[j].block_count);
        }
    }
    struct vos_storage_typed_device_layout untouched[VOS_STORAGE_TYPED_DEVICE_STORES];
    memset(untouched, 0xa5, sizeof(untouched));
    uint8_t original[sizeof(untouched)];
    memcpy(original, untouched, sizeof(original));
    struct vos_storage_typed_device_profile invalid = profile;
    invalid.stores[0].extent_bytes = 129u;
    REQUIRE(!vos_storage_typed_plan_device(&invalid, BLOCK, 64u, untouched));
    invalid = profile;
    invalid.stores[1].first_block = 31u;
    REQUIRE(!vos_storage_typed_plan_device(&invalid, BLOCK, 64u, untouched));
    invalid.stores[1].first_block = UINT64_MAX;
    REQUIRE(!vos_storage_typed_plan_device(&invalid, BLOCK, 64u, untouched));
    REQUIRE(!vos_storage_typed_plan_device(&profile, 64u, 64u, untouched));
    REQUIRE(memcmp(original, untouched, sizeof(original)) == 0);
    return 1;
}

static int observe_prefix(struct capture *capture)
{
    const struct vos_storage_typed_device_profile *active_profile = capture->pio.profile;
    struct vos_crypto_core *active_crypto = capture->prefix_crypto;
    REQUIRE(vos_storage_typed_reopen_device_store(
        active_profile, capture->index, capture->durable, sizeof(capture->durable),
        &reopened_medium, &reopened_store, active_crypto, capture->crypto_slot));
    const uint64_t generation = reopened_store.committed_generation;
    REQUIRE(generation >= capture->acknowledged && generation >= capture->last_reopened &&
            generation <= capture->newest);
    REQUIRE(reopened_medium.nonce_record.reserved_generation >= generation);
    capture->last_reopened = generation;
    if (active_crypto->rot_epoch_counter != capture->last_seal) {
        REQUIRE(generation == capture->newest);
        REQUIRE(capture->last_flushed_writes == capture->changed_blocks);
        capture->last_seal = active_crypto->rot_epoch_counter;
        ++capture->seal_boundaries;
    }
    if (capture->expect_seal && capture->seal_boundaries == 0u) {
        REQUIRE(generation == capture->acknowledged);
    }
    if (generation == capture->deleted_at) {
        struct vos_storage_extent unused;
        REQUIRE(vos_storage_typed_lookup(&reopened_store, capture->key.domain,
                                         &capture->key, &unused) == VOS_TREE_MISSING);
    } else if (generation > 1u) {
        uint8_t output[sizeof(payload)];
        size_t length = 0u;
        REQUIRE(vos_storage_typed_read_device_extent(
            active_profile, capture->index, &reopened_store, &capture->key,
            capture->durable, sizeof(capture->durable), output, sizeof(output), &length));
        const uint8_t *expected = generation == capture->replaced_at ? replacement : payload;
        REQUIRE(length == sizeof(payload) && memcmp(output, expected, length) == 0);
        if (capture->durable[BLOCK + 12u] == 0u) {
            memcpy(capture->committed_redo, capture->durable, sizeof(capture->durable));
        }
    }
    return 1;
}

/* The device fixture independently implements the finite register boundary. */
enum {
    REG_VERSION = 0u,
    REG_BLOCK_BYTES = 1u,
    REG_BLOCK_COUNT = 2u,
    REG_STATUS = 3u,
    REG_RESULT = 4u,
    REG_BLOCK = 5u,
    REG_COMMAND = 6u,
    REG_ACK = 7u,
    REG_DATA = 32u,
    STATUS_IDLE = 0u,
    STATUS_DONE = 2u,
    STATUS_ERROR = 3u,
    COMMAND_READ = 1u,
    COMMAND_WRITE = 2u,
    COMMAND_FLUSH = 3u,
    RESULT_IO = 4u
};

struct device_fixture {
    uint32_t index;
    uint64_t status;
    uint64_t command;
    uint64_t result;
    uint64_t block;
    uint32_t selected;
    size_t staged_bytes;
    uint8_t staging[BLOCK];
    const uint8_t *misplaced_read;
};

static FILE *publication_trace;
static struct device_fixture fixture;
static struct vos_storage_pio_device device;

static int load_register(void *context, size_t word, uint64_t *value)
{
    const struct device_fixture *bus = context;
    switch (word) {
    case REG_VERSION:
        *value = 1u;
        return 1;
    case REG_BLOCK_BYTES:
        *value = BLOCK;
        return 1;
    case REG_BLOCK_COUNT:
        *value = 64u;
        return 1;
    case REG_STATUS:
        *value = bus->status;
        return 1;
    case REG_RESULT:
        *value = bus->result;
        return 1;
    default:
        if (bus->status != STATUS_DONE || bus->command != COMMAND_READ ||
            word < REG_DATA || word >= REG_DATA + BLOCK / 8u) {
            return 0;
        }
        const size_t at = (word - REG_DATA) * 8u;
        *value = 0u;
        for (size_t i = 0u; i < 8u; ++i) {
            *value |= (uint64_t)bus->staging[at + i] << (8u * i);
        }
        return 1;
    }
}

static int issue_fixture_command(struct device_fixture *bus, uint64_t command)
{
    struct capture *capture = &captures[bus->index];
    const uint64_t first = profile.stores[bus->index].first_block;
    bus->command = command;
    bus->result = 0u;
    bus->status = STATUS_DONE;
    if (command == COMMAND_FLUSH) {
        if (publication_trace != NULL) {
            REQUIRE(fputc('F', publication_trace) != EOF);
        }
        ++capture->flushes;
        REQUIRE(observe_prefix(capture));
        if (capture->fail_flush) {
            capture->fail_flush = 0u;
            bus->status = STATUS_ERROR;
            bus->result = RESULT_IO;
        } else {
            capture->last_flushed_writes = capture->changed_blocks;
        }
        return 1;
    }
    REQUIRE(bus->selected);
    const size_t offset = (size_t)(bus->block - first) * BLOCK;
    if (command == COMMAND_READ) {
        const uint8_t *source = capture->durable + offset;
        if (bus->misplaced_read != NULL) {
            REQUIRE(bus->block == first + layouts[bus->index].extents.first_block);
            source = bus->misplaced_read;
        }
        memcpy(bus->staging, source, BLOCK);
        ++capture->reads;
        return 1;
    }
    REQUIRE(command == COMMAND_WRITE && bus->staged_bytes == BLOCK);
    REQUIRE(memcmp(capture->durable + offset, bus->staging, BLOCK) != 0);
    if (publication_trace != NULL) {
        REQUIRE(fputc('W', publication_trace) != EOF &&
                fputc((int)bus->block, publication_trace) != EOF &&
                fwrite(bus->staging, 1u, BLOCK, publication_trace) == BLOCK);
    }
    memcpy(capture->durable + offset, bus->staging, BLOCK);
    ++capture->changed_blocks;
    return observe_prefix(capture);
}

static int store_register(void *context, size_t word, uint64_t value)
{
    struct device_fixture *bus = context;
    struct capture *capture = &captures[bus->index];
    if (word == REG_ACK) {
        REQUIRE(value == 1u && (bus->status == STATUS_DONE || bus->status == STATUS_ERROR));
        if (bus->command == COMMAND_WRITE && capture->fail_write_ack) {
            capture->fail_write_ack = 0u;
            return 0;
        }
        if (bus->command == COMMAND_READ && capture->fail_read_ack_at == capture->reads) {
            capture->fail_read_ack_at = 0u;
            return 0;
        }
        const uint32_t index = bus->index;
        *bus = (struct device_fixture){.index = index};
        return 1;
    }
    REQUIRE(bus->status == STATUS_IDLE);
    if (word == REG_BLOCK) {
        const struct vos_storage_typed_device_store_profile *part = &profile.stores[bus->index];
        REQUIRE(value >= part->first_block && value - part->first_block < part->block_count);
        bus->block = value;
        bus->staged_bytes = 0u;
        bus->selected = 1u;
        return 1;
    }
    if (word == REG_COMMAND) {
        return issue_fixture_command(bus, value);
    }
    REQUIRE(bus->selected && bus->staged_bytes < BLOCK && word == REG_DATA + bus->staged_bytes / 8u);
    for (size_t i = 0u; i < 8u; ++i) {
        bus->staging[bus->staged_bytes + i] = (uint8_t)(value >> (8u * i));
    }
    bus->staged_bytes += 8u;
    return 1;
}

static int reset_and_bind(uint32_t index)
{
    fixture = (struct device_fixture){.index = index};
    const struct vos_storage_pio_bus bus = {
        .context = &fixture, .load = load_register, .store = store_register,
    };
    return vos_storage_pio_bind(&device, &bus, BLOCK, 64u, 2u) == VOS_STORAGE_PIO_OK;
}

static int reopen_pio(struct capture *capture)
{
    const unsigned reads = capture->reads;
    const struct vos_storage_typed_pio *pio = &capture->pio;
    uint8_t original[sizeof(capture->extents)];
    const size_t extent_offset = layouts[capture->index].extents.first_block * BLOCK;
    memcpy(original, capture->durable + extent_offset, pio->extent_length);
    REQUIRE(vos_storage_typed_open_pio(
        &capture->pio, &media[capture->index], &stores[capture->index], &crypto,
        capture->crypto_slot));
    REQUIRE(capture->reads == reads + profile.stores[capture->index].block_count);
    REQUIRE(memcmp(capture->extents, original, pio->extent_length) == 0);
    return 1;
}

static int format_and_open(const struct vos_storage_typed_device_profile *active_profile,
                           uint32_t index, uint32_t crypto_slot, uint32_t mode)
{
    struct capture *capture = &captures[index];
    struct vos_storage_typed_store *store = &stores[index];
    struct vos_storage_typed_medium *medium = &media[index];
    const struct vos_storage_typed_device_store_profile *part = &active_profile->stores[index];
    const uint64_t domain = part->domain_id;
    capture->index = index;
    capture->crypto_slot = crypto_slot;
    capture->prefix_crypto = &crypto;
    capture->acknowledged = 1u;
    capture->newest = 1u;
    capture->last_seal = crypto.rot_epoch_counter;
    capture->expect_seal = (uint32_t)(mode == VOS_STORAGE_COMMIT_FRESH);
    REQUIRE(vos_storage_typed_format(medium, store, &crypto, crypto_slot, domain, 1u,
                                     &part->geometry, &part->limits, 1u, 16u));
    REQUIRE(vos_storage_typed_encode_device_store(
        active_profile, index, medium, capture->extents, part->extent_bytes,
        capture->durable, sizeof(capture->durable)));
    capture->pio = (struct vos_storage_typed_pio){
        .device = &device, .profile = active_profile, .store_index = index,
        .snapshot = capture->snapshot, .encoding = capture->encoded,
        .volume_bytes = sizeof(capture->snapshot), .extent_backing = capture->extents,
        .extent_length = part->extent_bytes
    };
    REQUIRE(reset_and_bind(index));
    struct vos_storage_typed_pio invalid = capture->pio;
    invalid.volume_bytes -= BLOCK;
    REQUIRE(!vos_storage_typed_open_pio(&invalid, medium, store, &crypto, crypto_slot));
    REQUIRE(!store->open && capture->reads == 0u && capture->changed_blocks == 0u);
    const uint32_t refused_slots[] = {
        index == 0u ? VOS_CRYPTO_DOMAIN_USER : VOS_CRYPTO_DOMAIN_SYSTEM,
        VOS_CRYPTO_DOMAIN_CHECKPOINT,
        VOS_CRYPTO_MAX_DOMAINS,
    };
    for (size_t i = 0u; i < sizeof(refused_slots) / sizeof(refused_slots[0]); ++i) {
        REQUIRE(!vos_storage_typed_open_pio(
            &capture->pio, medium, store, &crypto, refused_slots[i]));
        REQUIRE(!store->open && capture->reads == 0u && capture->changed_blocks == 0u &&
                capture->flushes == 0u && fixture.status == STATUS_IDLE && !fixture.selected);
    }
    REQUIRE(reopen_pio(capture));
    return 1;
}

static int live_read_controls(struct capture *capture, const struct vos_storage_typed_key *empty_key)
{
    const uint32_t index = capture->index;
    struct vos_storage_typed_pio *pio = &capture->pio;
    struct vos_storage_typed_store *store = &stores[index];
    const uint64_t domain = profile.stores[index].domain_id;
    uint8_t output[sizeof(payload)];
    size_t length = 999u;
    const uint32_t reads = capture->reads;
    const uint32_t writes = capture->changed_blocks;
    uint8_t untouched[sizeof(output)];
    memset(untouched, 0xa5, sizeof(untouched));
    memcpy(output, untouched, sizeof(output));
    REQUIRE(!vos_storage_typed_read_pio(
        pio, store, profile.stores[1u - index].domain_id, &capture->key,
        output, sizeof(output), &length));
    REQUIRE(!vos_storage_typed_read_pio(
        pio, store, domain, &capture->key, output, sizeof(output) - 1u, &length));
    REQUIRE(length == 999u && memcmp(output, untouched, sizeof(output)) == 0);
    REQUIRE(vos_storage_typed_read_pio(pio, store, domain, empty_key, NULL, 0u, &length));
    REQUIRE(length == 0u && capture->reads == reads);
    REQUIRE(vos_storage_typed_read_pio(
        pio, store, domain, &capture->key, output, sizeof(output), &length));
    REQUIRE(length == sizeof(payload) && memcmp(output, payload, sizeof(payload)) == 0);
    REQUIRE(capture->reads == reads + 1u);

    /* Change only the device bytes after open to exercise the live read. */
    const size_t offset = layouts[index].extents.first_block * BLOCK;
    memcpy(output, untouched, sizeof(output));
    length = 999u;
    capture->durable[offset] ^= 0x81u;
    REQUIRE(!vos_storage_typed_read_pio(
        pio, store, domain, &capture->key, output, sizeof(output), &length));
    capture->durable[offset] ^= 0x81u;
    REQUIRE(length == 999u && memcmp(output, untouched, sizeof(output)) == 0);
    REQUIRE(capture->reads == reads + 2u && capture->changed_blocks == writes &&
            store->open && !device.requires_reset);
    return 1;
}

struct resident_traffic {
    const struct vos_resident_owner *owner;
    size_t common, private, replies, misclassified;
    size_t private_bytes, reply_bytes;
    size_t releases, premature;
};

static void observe_resident(void *context, uint32_t kind, const void *address, size_t size)
{
    struct resident_traffic *traffic = context;
    const uintptr_t at = (uintptr_t)address;
    const uintptr_t common = (uintptr_t)&traffic->owner->common;
    const uintptr_t owner = (uintptr_t)traffic->owner;
    if (at >= common && at - common < sizeof(traffic->owner->common)) {
        ++traffic->common;
        traffic->misclassified += kind != VOS_RESIDENT_COMMON;
        for (uint32_t i = 0u; i < VOS_RESIDENT_BACKINGS; ++i) {
            const struct vos_resident_backing *slot = &traffic->owner->common.backing[i];
            if (address != &slot->occupied || !slot->occupied) continue;
            ++traffic->releases;
            traffic->premature += slot->accepting || traffic->owner->common.grants;
            for (size_t j = 0u; j < sizeof(slot->bytes); ++j)
                traffic->premature += slot->bytes[j] != 0u;
        }
    } else if (at >= owner && at - owner < sizeof(*traffic->owner)) {
        ++traffic->private;
        traffic->private_bytes += size;
        traffic->misclassified += kind != VOS_RESIDENT_PRIVATE;
    } else {
        ++traffic->replies;
        traffic->reply_bytes += size;
        traffic->misclassified += kind != VOS_RESIDENT_RESPONSE;
    }
    traffic->misclassified += size == 0u;
}

static int matches_traffic(const struct resident_traffic *traffic, size_t reads, size_t payload_bytes)
{
    /* Each begin stores the sequence and pending request, then replies with
     * the sequence. Completion clears active and returns bytes and length. */
    const size_t private_bytes = sizeof(traffic->owner->sequence[0]) +
        sizeof(traffic->owner->pending[0]) + sizeof(traffic->owner->pending[0].active);
    return !traffic->common && !traffic->misclassified &&
           traffic->private == 3u * reads && traffic->private_bytes == private_bytes * reads &&
           traffic->replies == 2u * reads + payload_bytes &&
           traffic->reply_bytes == (sizeof(uint64_t) + sizeof(size_t)) * reads + payload_bytes;
}

struct resident_environment {
    struct vos_storage_typed_store store;
    struct vos_storage_typed_medium medium;
    struct vos_crypto_core crypto;
    struct vos_storage_pio_device device;
    struct device_fixture bus;
    struct vos_storage_typed_pio pio;
    uint8_t extent[4 * BLOCK], snapshot[VOLUME], encoding[VOLUME];
    struct vos_storage_typed_resident_receipt receipt;
    struct vos_storage_typed_resident_receipt successor;
    struct vos_storage_typed_resident_receipt fresh[VOS_RESIDENT_HOLDERS];
};

static int open_resident_service(struct capture *capture, struct resident_environment *env,
                                 struct resident_environment *service)
{
    const uint32_t slot = capture->crypto_slot;
    if (env == service) {
        env->crypto = crypto;
        env->bus = fixture;
        env->device = device;
        env->device.bus.context = &env->bus;
    }
    service->bus.index = capture->index;
    struct vos_storage_typed_pio *pio = &env->pio;
    *pio = (struct vos_storage_typed_pio){
        .device = &service->device, .profile = capture->pio.profile, .store_index = capture->index,
        .snapshot = env->snapshot, .encoding = env->encoding, .volume_bytes = VOLUME,
        .extent_backing = env->extent, .extent_length = capture->pio.extent_length
    };
    struct vos_storage_typed_store *store = &env->store;
    REQUIRE(vos_storage_typed_open_pio(pio, &env->medium, store, &service->crypto, slot));
    return 1;
}

static int open_resident_environment(struct capture *capture, struct resident_environment *env)
{
    return open_resident_service(capture, env, env);
}

static int resident_check(struct capture *capture, struct resident_environment *env, size_t prefix)
{
    REQUIRE(open_resident_environment(capture, env));
    const uint32_t slot = capture->crypto_slot;
    struct vos_storage_typed_pio *pio = &env->pio;
    struct vos_storage_typed_store *store = &env->store;
    struct vos_resident_owner *owner = mapped_owner(env, prefix);
    struct vos_storage_typed_resident_receipt *receipt = &env->receipt;
    const struct vos_storage_typed_key *key = &capture->key;
    const uint64_t domain = key->domain;
    struct resident_traffic traffic = {.owner = owner};
    REQUIRE(vos_resident_init(owner, 1u, store->committed_generation, UINT64_MAX,
                              observe_resident, &traffic));
    const uint32_t reads = capture->reads;
    REQUIRE(!vos_storage_typed_publish_resident_pio(
        pio, store, domain ^ 1u, key, 7u, owner, receipt));
    struct vos_storage_typed_key wrong = *key;
    ++wrong.attribute;
    REQUIRE(!vos_storage_typed_publish_resident_pio(
        pio, store, domain, &wrong, 7u, owner, receipt));
    REQUIRE(capture->reads == reads);
    const size_t offset = layouts[capture->index].extents.first_block * BLOCK;
    capture->durable[offset] ^= 1u;
    REQUIRE(!vos_storage_typed_publish_resident_pio(
        pio, store, domain, key, 7u, owner, receipt));
    capture->durable[offset] ^= 1u;
    REQUIRE(capture->reads == reads + 1u && receipt->store == NULL && traffic.common == 0u);
    REQUIRE(vos_storage_typed_publish_resident_pio(
        pio, store, domain, key, 7u, owner, receipt));
    const struct vos_resident_identity *id = &receipt->identity;
    REQUIRE(traffic.common != 0u && id->domain == domain && id->owner == 7u &&
            id->object == key->object && id->version == key->version &&
            id->generation == store->committed_generation &&
            id->kind == (capture->index == 0u ? VOS_RESIDENT_SYSTEM : VOS_RESIDENT_USER));
    struct vos_resident_handle handles[VOS_RESIDENT_HOLDERS];
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        REQUIRE(vos_resident_admit(owner, h, domain, id, h, sizeof(payload) - h,
                                   1u, 99u, &handles[h]));
    }
    REQUIRE(!traffic.misclassified);
    traffic = (struct resident_traffic){.owner = owner};
    REQUIRE(mprotect(env, prefix, PROT_READ) == 0);
    REQUIRE(rejects_silent_store(&owner->common.next_token) &&
            rejects_silent_store(&store->committed_generation) &&
            rejects_silent_store(&env->medium.checkpoint.generation) &&
            rejects_silent_store(&env->crypto.domain_context[slot]) &&
            rejects_silent_store(&pio->open_epoch) &&
            rejects_silent_store(&receipt->identity.version));
    const uint32_t writes = capture->changed_blocks;
    const uint32_t flushes = capture->flushes;
    uint8_t output[sizeof(payload)];
    uint64_t sequence = 0u;
    size_t length = 0u;
    size_t completed = 0u, returned = 0u;
    for (size_t start = 0u; start < sizeof(payload); ++start) {
        for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
            const size_t count = sizeof(payload) - h - start;
            length = SIZE_MAX;
            memset(output, 0xa5, sizeof(output));
            REQUIRE(vos_resident_begin(owner, &handles[h], domain, start, count, 2u, &sequence));
            REQUIRE(vos_resident_complete(owner, &handles[h], domain, sequence, 3u,
                                          VERIFY_EXACT, receipt,
                                          output, sizeof(output), &length));
            REQUIRE(length == count && (!count || memcmp(output, payload + h + start, count) == 0));
            ++completed;
            returned += count;
            REQUIRE(matches_traffic(&traffic, completed, returned));
        }
    }
    REQUIRE(capture->reads == reads + 2u && capture->changed_blocks == writes &&
            capture->flushes == flushes);
    REQUIRE(mprotect(env, prefix, PROT_READ | PROT_WRITE) == 0);

    /* Corrupt a byte outside this holder's window. Even an empty request
     * must reauthenticate the entire retained extent before completion. */
    REQUIRE(vos_resident_begin(owner, &handles[1], domain, 0u, 0u, 4u, &sequence));
    owner->common.backing[0].bytes[0] ^= 1u;
    length = 999u;
    REQUIRE(!vos_resident_complete(owner, &handles[1], domain, sequence, 5u,
                                   VERIFY_EXACT, receipt,
                                   output, sizeof(output), &length));
    REQUIRE(length == 999u && owner->pending[1].active);
    owner->common.backing[0].bytes[0] ^= 1u;
    REQUIRE(vos_resident_complete(owner, &handles[1], domain, sequence, 5u,
                                  VERIFY_EXACT, receipt,
                                  output, sizeof(output), &length) && length == 0u);
    store->medium->checkpoint.checkpoint_mac[0] ^= 1u;
    REQUIRE(!vos_storage_typed_verify_resident_pio(receipt, id, payload, sizeof(payload)));
    store->medium->checkpoint.checkpoint_mac[0] ^= 1u;
    REQUIRE(vos_storage_typed_verify_resident_pio(receipt, id, payload, sizeof(payload)));
    REQUIRE(vos_storage_typed_open_pio(pio, &env->medium, store, &env->crypto, slot));
    REQUIRE(!vos_storage_typed_verify_resident_pio(receipt, id, payload, sizeof(payload)));

    struct vos_storage_typed_key empty = *key;
    ++empty.object;
    REQUIRE(vos_resident_init(owner, 2u, store->committed_generation, UINT64_MAX, NULL, NULL));
    REQUIRE(vos_storage_typed_publish_resident_pio(
        pio, store, domain, &empty, 7u, owner, receipt));
    REQUIRE(receipt->length == 0u && vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
    if (slot == VOS_CRYPTO_DOMAIN_SYSTEM) {
        /* Both keys name valid empty extents with identical public object
         * and version. Substituting only the attribute must fail. */
        struct vos_storage_extent neighbor;
        ++receipt->key.attribute;
        REQUIRE(vos_storage_typed_lookup(store, domain, &receipt->key, &neighbor) == VOS_TREE_FOUND);
        REQUIRE(!neighbor.byte_length && !vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
        --receipt->key.attribute;
        REQUIRE(vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
        REQUIRE(vos_crypto_core_lock_domain(&env->crypto, slot));
        REQUIRE(!vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
        REQUIRE(vos_crypto_core_unlock_domain(
            &env->crypto, slot, domain, 1u, master_key, sizeof(master_key)));
        REQUIRE(vos_storage_typed_lookup(store, domain, &empty, &neighbor) == VOS_TREE_FOUND);
        REQUIRE(!vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
    } else {
        const struct vos_storage_typed_checkpoint *cp = &env->medium.checkpoint;
        uint64_t epoch = 0u;
        uint8_t root[VOS_CRYPTO_DIGEST_BYTES];
        REQUIRE(vos_crypto_core_seal_epoch(&env->crypto, slot, cp->fresh_region_id,
                                           cp->fresh_region_version + 1u, cp->fresh_state_digest,
                                           &epoch, root));
        REQUIRE(epoch > cp->sealed_epoch && !vos_storage_typed_verify_resident_pio(receipt, id, NULL, 0u));
    }
    const uint32_t before_exhaustion = capture->reads;
    pio->open_epoch = UINT64_MAX;
    REQUIRE(!vos_storage_typed_open_pio(pio, &env->medium, store, &env->crypto, slot));
    REQUIRE(!store->open && pio->open_epoch == UINT64_MAX && capture->reads == before_exhaustion);
    return 1;
}

static int resident_read_controls(struct capture *capture)
{
    size_t prefix = 0u, size = 0u;
    struct resident_environment *env = map_resident_fixture(sizeof(*env), &prefix, &size);
    REQUIRE(env != MAP_FAILED);
    const int ok = resident_check(capture, env, prefix);
    REQUIRE(munmap(env, size) == 0);
    return ok;
}

enum edit { NEW_VERSION, CLOSE_FIRST, REWRITE_KEY, DELETE_KEY, FRESH_SUCCESSOR, SECOND_COMMIT };

/* At each changed-block prefix observe_prefix reopens the durable image
 * and checks the original key independently of the live resident owner. */
static int publish_edit(struct capture *capture, struct vos_storage_typed_pio *pio,
                        struct vos_storage_typed_store *store,
                        const struct vos_storage_typed_key *key, const uint8_t *bytes)
{
    const struct vos_storage_typed_tx_spec tx = {
        .op_kind = bytes == NULL ? VOS_STORAGE_OP_DELETE : VOS_STORAGE_OP_INSERT,
        .commit_mode = capture->expect_seal ? VOS_STORAGE_COMMIT_FRESH : VOS_STORAGE_COMMIT_ROLLBACKABLE,
        .fresh_region_id = 7u, .fresh_region_version = 1u, .key = *key
    };
    const struct vos_storage_typed_pio_payload input = {bytes, sizeof(payload)};
    capture->newest = store->committed_generation + 1u;
    REQUIRE(bytes == NULL ? vos_storage_typed_reserve(store, key->domain, &tx) :
            vos_storage_typed_reserve_pio(pio, store, key->domain, &tx, &input, 1u));
    REQUIRE(vos_storage_typed_stage(store, key->domain));
    uint64_t ack = 0u;
    REQUIRE(vos_storage_typed_publish(store, key->domain, VOS_STORAGE_CUT_NONE, &ack));
    REQUIRE(ack == capture->newest && ack == capture->last_reopened);
    capture->acknowledged = ack;
    return 1;
}

static int check_policy(struct vos_resident_owner *owner,
                        const struct vos_resident_handle *handle, uint64_t sequence,
                        struct vos_storage_typed_resident_receipt *receipt,
                        vos_resident_verifier verify, const uint8_t *expected)
{
    uint8_t output[sizeof(payload)];
    memset(output, 0xa5, sizeof(output));
    size_t length = SIZE_MAX;
    const int ok = vos_resident_complete(
        owner, handle, handle->identity.domain, sequence, 5u,
        verify, receipt, output, sizeof(output), &length);
    if (expected == NULL) {
        REQUIRE(!ok && length == SIZE_MAX);
        for (size_t i = 0u; i < sizeof(output); ++i) {
            REQUIRE(output[i] == 0xa5u);
        }
    } else {
        REQUIRE(ok && length == handle->length &&
                memcmp(output, expected + handle->start, length) == 0);
    }
    return 1;
}

static int check_transfer(struct vos_resident_owner *owner,
                          const struct vos_resident_handle *handle, uint64_t sequence,
                          struct vos_storage_typed_resident_receipt *receipt,
                          const uint8_t *expected)
{
    return check_policy(owner, handle, sequence, receipt, VERIFY_RETAINED, expected);
}

enum sweep_fault {
    LOST_PUBLICATION, EPOCH_DRIFT, RESTARTED, LOAN, DEVICE, REBOUND_ROOT,
    MISSING_HANDLE, OMITTED_SLOT, DIRTY_HANDLE, DIRTY_CAP, DIRTY_SAVED,
    DIRTY_FRAME, DIRTY_GRANT, DIRTY_PRIVATE, LATE_REPLY, BACKING_DRIFT,
    SWEEP_FAULTS
};

static int damaged_sweep(struct vos_resident_native_sweep *s, enum sweep_fault fault, int final)
{
    struct vos_kernel_effect_state *k = &s->kernel;
    struct vos_kernel_unit *u = &k->unit[2];
    struct vos_resident_owner *o = s->attempt.owner;
    switch (fault) {
    case LOST_PUBLICATION: s->bitmap &= ~k->masks[1]; break;
    case EPOCH_DRIFT: ++k->epoch; break;
    case RESTARTED: k->started = 1u; break;
    case LOAN: k->loans = 1u; break;
    case DEVICE: k->devices = 1u; break;
    case REBOUND_ROOT: k->roots[1] = k->roots[2]; break;
    case MISSING_HANDLE: u->owned_bytes = k->unit[1].owned_bytes; break;
    case OMITTED_SLOT: u->owned_count = 0u; break;
    case DIRTY_HANDLE: u->owned_bytes[u->owned_length - 1u] = 1u; break;
    case DIRTY_CAP: u->owned_caps[0] = k->roots[1]; break;
    case DIRTY_SAVED: u->saved[32] = k->roots[1]; break;
    case DIRTY_FRAME:
        u->frames[VOS_KERNEL_FRAME_DEPTH - 1u][VOS_KERNEL_FRAME_SLOTS - 1u] = k->roots[1];
        break;
    case DIRTY_GRANT: u->grants[VOS_SUPERVISOR_UNITS - 1u] = k->roots[1]; break;
    case DIRTY_PRIVATE: u->bytes[VOS_KERNEL_PRIVATE_BYTES - 1u] = 1u; break;
    case LATE_REPLY: o->pending[0].active = 1u; break;
    case BACKING_DRIFT: o->common.backing[1].bytes[0] ^= 1u; break;
    default: return 0;
    }
    struct vos_resident_owner before;
    memcpy(&before, o, sizeof(before));
    REQUIRE(!(final ? vos_resident_native_release(s) : vos_resident_native_scan(s)));
    REQUIRE(s->attempt.phase == VOS_RESIDENT_SCALAR_REFUSED &&
            !vos_resident_native_scan(s) && !vos_resident_native_release(s) &&
            memcmp(&before, o, sizeof(before)) == 0);
    return 1;
}

/* Each child inherits the same one-use attempt. Damage both before the
 * initial pass and behind its cursor, without reviving a refused ticket. */
static int sweep_controls(struct vos_resident_native_sweep *s, int final)
{
    for (enum sweep_fault fault = LOST_PUBLICATION; fault < SWEEP_FAULTS; ++fault) {
        const pid_t child = fork();
        REQUIRE(child >= 0);
        if (child == 0) _exit(damaged_sweep(s, fault, final) ? 0 : 1);
        int status = 0;
        REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return 1;
}

/* Give the scalar producer the actual two holder records used for the
 * reads. Its architectural bitmap and register observations are modeled. */
static int contain_versions(struct vos_resident_owner *owner, struct resident_environment *env,
                            struct vos_resident_handle *first, uint64_t original,
                            struct vos_resident_handle *peer, uint64_t current, int controls)
{
    struct vos_resident_native_sweep s = {.owner = owner, .holders = {first, peer}};
    struct vos_kernel_effect_state *kernel = &s.kernel;
    const struct vos_resident_scalar_binding binding = {
        .epoch = 7u, .members = vos_m8a_supervisor_manifest.restart_members,
        .holder_units = {1u, 2u}
    };
    vos_cap_t roots[VOS_KERNEL_EFFECT_UNITS] = {0};
    uint64_t masks[VOS_KERNEL_EFFECT_UNITS] = {0};
    uint64_t clock = 0u;
    REQUIRE(vos_kernel_effect_init(kernel, &vos_m8a_supervisor_manifest, binding.epoch));
    for (uint32_t i = 0u; i < kernel->manifest.units; ++i) {
        roots[i].value = i;
        roots[i].tag = 1u;
        masks[i] = UINT64_C(1) << i;
    }
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        const uint32_t unit = binding.holder_units[h];
        REQUIRE(unit < kernel->manifest.units);
        s.caps[h] = roots[unit];
        REQUIRE(vos_kernel_own(kernel, unit, (uint8_t *)s.holders[h], sizeof(*s.holders[h]),
                               &s.caps[h], 1u));
    }
    REQUIRE(vos_kernel_effect_bind(kernel, roots, masks, &s.bitmap, &clock, 4u));
    struct vos_supervisor_execution execution;
    REQUIRE(vos_supervisor_execute(&kernel->manifest, 0u, 0u, &vos_kernel_supervisor_effects,
                                    kernel, &execution) == VOS_SUPERVISOR_EXECUTED);
    kernel->unit[binding.holder_units[1]].running = 0u;
    vos_resident_scalar_init(&s.attempt);
    REQUIRE(owner->pending[1].active);
    const uint64_t mask = vos_resident_scalar_prepare(&s.attempt, owner, kernel, &binding);
    REQUIRE(mask == binding.members && !owner->pending[0].active && !owner->pending[1].active);
    REQUIRE(!vos_resident_native_scan(&s) && !vos_resident_native_release(&s));
    REQUIRE(check_transfer(owner, first, original, &env->receipt, NULL));
    REQUIRE(check_transfer(owner, peer, current, &env->successor, NULL));
    s.bitmap |= mask;
    kernel->resident_clean = 1u;
    REQUIRE(vos_resident_scalar_finish(&s.attempt, s.bitmap) && kernel->epoch == binding.epoch + 1u);
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        REQUIRE(!s.holders[h]->token && !s.caps[h].tag && !owner->common.reservation[h].live);
    }
    const struct vos_resident_backing *backing = owner->common.backing;
    REQUIRE(backing[0].occupied && !backing[0].accepting &&
            backing[1].occupied && !backing[1].accepting &&
            memcmp(backing[0].bytes, payload, sizeof(payload)) == 0 &&
            memcmp(backing[1].bytes, replacement, sizeof(replacement)) == 0);
    REQUIRE(!vos_kernel_replenish(kernel, kernel->epoch, roots, masks));
    REQUIRE(!vos_resident_scalar_finish(&s.attempt, s.bitmap));
    REQUIRE(!vos_resident_native_release(&s));
    if (controls) REQUIRE(sweep_controls(&s, 0));
    REQUIRE(vos_resident_native_scan(&s));
    REQUIRE(backing[0].occupied && backing[1].occupied &&
            memcmp(&owner->common, &s.attempt.closed, sizeof(owner->common)) == 0);
    if (controls) REQUIRE(sweep_controls(&s, 1));
    REQUIRE(vos_resident_native_release(&s));
    REQUIRE(!vos_resident_native_scan(&s) && !vos_resident_native_release(&s));
    const uint8_t zero[VOS_RESIDENT_BYTES] = {0};
    for (uint32_t i = 0u; i < VOS_RESIDENT_BACKINGS; ++i) {
        REQUIRE(!backing[i].occupied && !backing[i].accepting &&
                memcmp(backing[i].bytes, zero, sizeof(zero)) == 0);
        REQUIRE(memcmp(s.attempt.closed.backing[i].bytes, zero, sizeof(zero)) == 0);
    }
    REQUIRE(owner->common.grants == 0u);
    REQUIRE(!vos_kernel_replenish(kernel, kernel->epoch, roots, masks));
    for (uint32_t i = 0u; i < kernel->manifest.units; ++i) {
        roots[i].value += kernel->manifest.units;
        masks[i] = UINT64_C(1) << roots[i].value;
    }
    REQUIRE(vos_kernel_replenish(kernel, kernel->epoch, roots, masks));
    REQUIRE(vos_supervisor_execute(&kernel->manifest, 0u, 0u, &vos_kernel_supervisor_effects,
                                    kernel, &execution) == VOS_SUPERVISOR_EXECUTED);
    REQUIRE(kernel->started == binding.members && s.bitmap == mask && kernel->retired_mask == mask);
    REQUIRE(!vos_resident_native_release(&s));
    return 1;
}

static int export_resident;
static int export_tree;
static int export_replacement;

static void print_hex(const uint8_t *bytes, size_t length)
{
    for (size_t i = 0u; i < length; ++i) printf("%02x", (unsigned)bytes[i]);
}

/* Export the authenticated one-leaf successor from the same publication
 * as the two reservations. The public test keys stay in the crypto core. */
static int export_successor(const struct vos_storage_typed_store *store, const struct capture *capture)
{
    const struct vos_storage_typed_checkpoint *cp = &store->medium->checkpoint;
    const size_t block = store->medium->geometry.block_bytes;
    REQUIRE(cp->height == 0u && cp->root < cp->used && cp->used <= 4u && block == 320u);
    REQUIRE(cp->snapshot_count == 1u && cp->dead_count <= 1u && cp->fresh_key_count == 0u);
    uint8_t serialized[CHECKPOINT_HEADER_BYTES + 8u + 16u + 4u * CHECKPOINT_AUTH_BYTES];
    const size_t length = vos_storage_wire_serialize_typed_checkpoint(cp, serialized);
    REQUIRE(length && length <= sizeof(serialized));
    REQUIRE(vos_crypto_core_verify_commit_mac(store->crypto, store->crypto_slot, serialized,
                                              length, cp->checkpoint_mac));
    const uint8_t *root = store->plain_arena + (size_t)cp->root * block;
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    REQUIRE(vos_storage_typed_object_digest(store, root, block, digest));
    REQUIRE(memcmp(digest, cp->root_digest, sizeof(digest)) == 0);
    print_hex(serialized, length);
    putchar(' ');
    print_hex(root, block);
    putchar(' ');
    print_hex(capture->durable, sizeof(capture->durable));
    putchar('\n');
    return !ferror(stdout);
}

/* Only published fixture bytes and public context identifiers cross the
 * native boundary. Obtain both payload digests from the live successor. */
static int export_admission(const struct vos_storage_typed_resident_receipt *r,
                            const uint8_t *bytes)
{
    const struct vos_storage_typed_store *store = r->store;
    struct vos_storage_extent extent;
    struct vos_crypto_domain_binding binding;
    uint8_t key[VOS_STORAGE_TYPED_KEY_BYTES];
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    REQUIRE(vos_crypto_core_domain_binding(store->crypto, store->crypto_slot, &binding));
    REQUIRE(vos_storage_typed_key_encode(&r->key, key, sizeof(key)));
    REQUIRE(vos_storage_typed_lookup(store, r->identity.domain, &r->key, &extent) == VOS_TREE_FOUND);
    REQUIRE(r->length == sizeof(payload) && extent.byte_length == r->length);
    REQUIRE(vos_storage_typed_object_digest(store, bytes, r->length, digest));
    REQUIRE(memcmp(digest, extent.content_digest, sizeof(digest)) == 0);
    const uint32_t index = r->pio->store_index;
    const uint64_t base = r->pio->profile->stores[index].first_block;
    REQUIRE(extent.block_address >= base && extent.block_address - base < VOLUME / BLOCK);
    const size_t offset = (size_t)(extent.block_address - base) * BLOCK;
    uint8_t descriptor[VOS_STORAGE_EXTENT_BYTES];
    REQUIRE(vos_storage_extent_encode(&extent, descriptor, sizeof(descriptor)));
    printf("%u %llu %llu %llu %llu %u ", store->crypto_slot,
           (unsigned long long)r->identity.owner, (unsigned long long)r->pio->open_epoch,
           (unsigned long long)binding.key_context, (unsigned long long)r->identity.generation,
           r->pinned);
    print_hex(key, sizeof(key));
    putchar(' ');
    print_hex(bytes, r->length);
    putchar(' ');
    print_hex(r->checkpoint_mac, sizeof(r->checkpoint_mac));
    putchar(' ');
    print_hex(descriptor, sizeof(descriptor));
    putchar(' ');
    print_hex(captures[index].durable + offset, r->length);
    putchar(' ');
    print_hex(r->identity.root, sizeof(r->identity.root));
    putchar('\n');
    return !ferror(stdout);
}

static int version_check(struct capture *capture, struct resident_environment *env,
                         size_t prefix, enum edit change)
{
    const uint32_t slot = capture->crypto_slot;
    const uint64_t domain = capture->key.domain;
    REQUIRE(publish_edit(capture, &capture->pio, &stores[capture->index], &capture->key, payload));
    REQUIRE(open_resident_environment(capture, env));
    capture->prefix_crypto = &env->crypto;
    struct vos_storage_typed_store *store = &env->store;
    struct vos_storage_typed_pio *pio = &env->pio;
    struct vos_storage_typed_resident_receipt *old = &env->receipt;
    struct vos_storage_typed_resident_receipt *next = &env->successor;
    struct vos_resident_owner *owner = mapped_owner(env, prefix);
    struct resident_traffic traffic = {.owner = owner};
    struct vos_resident_owner unpinned;
    struct vos_storage_typed_resident_receipt early;
    REQUIRE(vos_resident_init(&unpinned, 1u, store->committed_generation, UINT64_MAX, NULL, NULL));
    REQUIRE(vos_storage_typed_publish_resident_pio(
        pio, store, domain, &capture->key, 7u, &unpinned, &early));
    REQUIRE(!early.pinned && vos_storage_typed_verify_retained_pio(
        &early, &early.identity, payload, sizeof(payload)));
    REQUIRE(vos_storage_typed_retain_snapshot(store, domain, store->committed_generation));
    REQUIRE(!vos_storage_typed_verify_retained_pio(&early, &early.identity, payload, sizeof(payload)));
    REQUIRE(vos_resident_init(owner, 1u, store->committed_generation, UINT64_MAX,
                              observe_resident, &traffic));
    REQUIRE(vos_storage_typed_publish_resident_pio(
        pio, store, domain, &capture->key, 7u, owner, old));
    struct vos_resident_handle first, peer;
    uint64_t original = 0u, current = 0u;
    REQUIRE(vos_resident_admit(owner, 0u, domain, &old->identity, 1u,
                               sizeof(payload) - 1u, 1u, 99u, &first));
    REQUIRE(vos_resident_begin(owner, &first, domain, 0u, first.length, 2u, &original));

    struct vos_storage_typed_key key = capture->key;
    if (change == DELETE_KEY) {
        capture->deleted_at = store->committed_generation + 1u;
    } else if (change == REWRITE_KEY) {
        capture->replaced_at = store->committed_generation + 1u;
    } else {
        ++key.version;
        capture->expect_seal = change == FRESH_SUCCESSOR;
    }
    if (export_replacement) {
        REQUIRE(publication_trace == NULL && change == NEW_VERSION && store->committed_generation == 2u);
        publication_trace = fopen(slot == VOS_CRYPTO_DOMAIN_SYSTEM ? "system.bin" : "user.bin", "wb");
        REQUIRE(publication_trace != NULL &&
                fwrite(capture->durable, 1u, VOLUME, publication_trace) == VOLUME);
    }
    REQUIRE(publish_edit(capture, pio, store, &key, change == DELETE_KEY ? NULL : replacement));
    if (export_replacement) {
        REQUIRE(capture->acknowledged == 3u && fclose(publication_trace) == 0);
        publication_trace = NULL;
    }
    REQUIRE(!vos_storage_typed_verify_resident_pio(old, &first.identity, payload, sizeof(payload)));
    REQUIRE(!vos_storage_typed_verify_retained_pio(&early, &early.identity, payload, sizeof(payload)));
    early.pinned = 1u;
    REQUIRE(!vos_storage_typed_verify_retained_pio(&early, &early.identity, payload, sizeof(payload)));
    if (change == REWRITE_KEY || change == DELETE_KEY) {
        REQUIRE(check_transfer(owner, &first, original, old, NULL));
        REQUIRE(owner->pending[0].active);
        REQUIRE(!vos_storage_typed_verify_retained_pio(
            old, &first.identity, replacement, sizeof(replacement)));
        return 1;
    }
    if (change == FRESH_SUCCESSOR || change == SECOND_COMMIT) {
        if (change == FRESH_SUCCESSOR) {
            REQUIRE(capture->seal_boundaries == 1u && env->medium.checkpoint.sealed_epoch != 0u);
        } else {
            REQUIRE(vos_storage_typed_verify_retained_pio(
                old, &first.identity, payload, sizeof(payload)));
            const struct vos_storage_typed_tx_spec compact = {
                .op_kind = VOS_STORAGE_OP_COMPACT, .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE
            };
            capture->newest = store->committed_generation + 1u;
            uint64_t ack = 0u;
            REQUIRE(vos_storage_typed_reserve(store, domain, &compact));
            REQUIRE(vos_storage_typed_stage(store, domain));
            REQUIRE(vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack));
            REQUIRE(ack == first.identity.generation + 2u);
        }
        struct vos_storage_extent live;
        REQUIRE(vos_storage_typed_lookup(store, domain, &capture->key, &live) == VOS_TREE_FOUND);
        REQUIRE(!vos_storage_typed_verify_retained_pio(old, &first.identity, payload, sizeof(payload)));
        REQUIRE(check_transfer(owner, &first, original, old, NULL));
        return 1;
    }

    const int user = slot == VOS_CRYPTO_DOMAIN_USER;
    REQUIRE(vos_storage_typed_verify_retained_pio(
        old, &first.identity, payload, sizeof(payload)) == user);
    REQUIRE(old->pinned == (uint32_t)user);
    if (!user) {
        REQUIRE(!vos_storage_typed_replace_resident_pio(pio, store, domain, &key, old, owner, next));
        vos_resident_generation(owner, store->committed_generation);
    }
    const uint32_t before = capture->reads;
    struct vos_storage_typed_key wrong = key;
    ++wrong.attribute;
    REQUIRE(!vos_storage_typed_replace_resident_pio(pio, store, domain, &wrong, old, owner, next));
    REQUIRE(!vos_storage_typed_replace_resident_pio(pio, store, domain, &key, old, owner, old));
    old->checkpoint_mac[0] ^= 1u;
    REQUIRE(!vos_storage_typed_replace_resident_pio(pio, store, domain, &key, old, owner, next));
    old->checkpoint_mac[0] ^= 1u;
    REQUIRE(capture->reads == before);
    const size_t at = (layouts[capture->index].extents.first_block + 1u) * BLOCK;
    capture->durable[at] ^= 1u;
    REQUIRE(!vos_storage_typed_replace_resident_pio(pio, store, domain, &key, old, owner, next));
    REQUIRE(owner->common.current == 0u && !owner->common.backing[1].occupied &&
            owner->pending[0].active && next->store == NULL);
    capture->durable[at] ^= 1u;
    REQUIRE(vos_storage_typed_replace_resident_pio(pio, store, domain, &key, old, owner, next));
    REQUIRE(capture->reads == before + 2u);
    REQUIRE(vos_resident_admit(owner, 1u, domain, &next->identity, 0u,
                               sizeof(replacement), 1u, 99u, &peer));
    REQUIRE(vos_resident_begin(owner, &peer, domain, 0u, peer.length, 2u, &current));
    /* The original user read is live under the pinned policy only.
     * Neither an unavailable verifier nor a missing receipt may serve the
     * fresh request, even though its payload and checkpoint are intact. */
    REQUIRE(check_policy(owner, &first, original, old, VERIFY_EXACT, NULL));
    REQUIRE(check_policy(owner, &peer, current, next, 0, NULL));
    REQUIRE(check_policy(owner, &peer, current, NULL, VERIFY_EXACT, NULL));
    REQUIRE(check_policy(owner, &peer, current, NULL, VERIFY_RETAINED, NULL));
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    REQUIRE(check_policy(owner, &peer, current, next, (vos_resident_verifier)3u, NULL));
#endif
    REQUIRE(check_transfer(owner, &first, original, next, NULL));
    REQUIRE(check_transfer(owner, &peer, current, old, NULL));
    owner->common.backing[0].bytes[0] ^= 1u;
    REQUIRE(check_transfer(owner, &first, original, old, NULL));
    owner->common.backing[0].bytes[0] ^= 1u;
    env->medium.checkpoint.checkpoint_mac[0] ^= 1u;
    REQUIRE(check_transfer(owner, &first, original, old, NULL));
    REQUIRE(check_transfer(owner, &peer, current, next, NULL));
    env->medium.checkpoint.checkpoint_mac[0] ^= 1u;
    REQUIRE(owner->pending[0].active && owner->pending[1].active);

    traffic = (struct resident_traffic){.owner = owner};
    const uint32_t writes = capture->changed_blocks;
    const uint32_t flushes = capture->flushes;
    REQUIRE(mprotect(env, prefix, PROT_READ) == 0);
    REQUIRE(rejects_silent_store(&old->identity.version) &&
            rejects_silent_store(&next->identity.version));
    for (size_t i = 1u; i <= 8u; ++i) {
        REQUIRE(check_transfer(owner, &first, original, old, user ? payload : NULL));
        REQUIRE(check_transfer(owner, &peer, current, next, replacement));
        if (user) {
            REQUIRE(vos_resident_begin(owner, &first, domain, 0u, first.length, 5u, &original));
        }
        REQUIRE(vos_resident_begin(owner, &peer, domain, 0u, peer.length, 5u, &current));
        REQUIRE(matches_traffic(&traffic, user ? 2u * i : i,
                                i * (peer.length + (user ? first.length : 0u))));
    }
    REQUIRE(mprotect(env, prefix, PROT_READ | PROT_WRITE) == 0);
    REQUIRE(capture->reads == before + 2u && capture->changed_blocks == writes &&
            capture->flushes == flushes);
    if (export_resident) {
        REQUIRE(export_admission(old, payload));
        REQUIRE(export_admission(next, replacement));
        if (export_tree) REQUIRE(export_successor(store, capture));
    }

    if (change == CLOSE_FIRST) {
        /* A closed predecessor remains charged. It cannot cancel the peer. */
        REQUIRE(!vos_resident_retire_predecessor(owner, &first.identity, 0));
        REQUIRE(!owner->pending[0].active && owner->pending[1].active &&
                owner->common.backing[0].occupied && !owner->common.backing[0].accepting &&
                memcmp(owner->common.backing[0].bytes, payload, sizeof(payload)) == 0);
        REQUIRE(check_transfer(owner, &first, original, old, NULL));
        REQUIRE(check_transfer(owner, &peer, current, next, replacement));
        REQUIRE(vos_resident_begin(owner, &peer, domain, 0u, peer.length, 5u, &current));
    }
    REQUIRE(contain_versions(owner, env, &first, original, &peer, current, 0));
    REQUIRE(vos_resident_crash(owner, 2u));
    REQUIRE(vos_storage_typed_open_pio(pio, &env->medium, store, &env->crypto, slot));
    REQUIRE(!vos_storage_typed_verify_retained_pio(old, &old->identity, payload, sizeof(payload)));
    REQUIRE(!vos_storage_typed_verify_retained_pio(next, &next->identity, replacement, sizeof(replacement)));
    if (export_replacement) {
        /* Delete just the newly published key after reset. Keep the
         * earlier key and its retained snapshot for independent recovery. */
        publication_trace = fopen(slot == VOS_CRYPTO_DOMAIN_SYSTEM ? "system.bin" : "user.bin", "ab");
        REQUIRE(publication_trace != NULL);
        REQUIRE(publish_edit(capture, pio, store, &key, NULL));
        REQUIRE(capture->acknowledged == 4u &&
                fwrite(capture->durable, 1u, VOLUME, publication_trace) == VOLUME && fclose(publication_trace) == 0);
        publication_trace = NULL;
    }
    return 1;
}

static struct vos_storage_typed_device_profile version_profile(void)
{
    struct vos_storage_typed_device_profile placed = profile;
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        placed.stores[i].redo_frames = 2u;
        placed.stores[i].extent_bytes = 2u * BLOCK;
    }
    return placed;
}

/* Recover only from the target's readback, without the live publisher,
 * its work buffers, or a supplied generation. */
static int recover_replacement(void)
{
    const struct vos_storage_typed_device_profile placed = version_profile();
    const uint32_t slots[] = {VOS_CRYPTO_DOMAIN_SYSTEM, VOS_CRYPTO_DOMAIN_USER};
    REQUIRE(vos_storage_typed_plan_device(&placed, BLOCK, 64u, layouts));
    for (uint32_t index = 0u; index < VOS_STORAGE_TYPED_DEVICE_STORES; ++index) {
        struct capture *capture = &captures[index];
        const uint64_t domain = placed.stores[index].domain_id;
        capture->pio.profile = &placed;
        capture->crypto_slot = slots[index];
        capture->prefix_crypto = &crypto;
        capture->index = index;
        capture->key = (struct vos_storage_typed_key){.domain = domain, .object = 7u, .version = 1u};
        capture->acknowledged = 2u;
        capture->newest = 4u;
        REQUIRE(fread(capture->durable, 1u, VOLUME, stdin) == VOLUME && observe_prefix(capture));
        struct vos_storage_typed_key next = capture->key;
        next.version = 2u;
        uint8_t output[sizeof(payload)];
        uint8_t untouched[sizeof(output)];
        memset(untouched, 0xa5, sizeof(untouched));
        memcpy(output, untouched, sizeof(output));
        size_t length = 999u;
        const int found = vos_storage_typed_read_device_extent(
            &placed, index, &reopened_store, &next, capture->durable, VOLUME, output, sizeof(output), &length);
        if (capture->last_reopened == 3u) {
            REQUIRE(found && length == sizeof(replacement) && memcmp(output, replacement, length) == 0);
        } else {
            struct vos_storage_extent unused;
            REQUIRE(vos_storage_typed_lookup(&reopened_store, domain, &next, &unused) == VOS_TREE_MISSING);
            REQUIRE(!found && length == 999u && memcmp(output, untouched, sizeof(output)) == 0);
        }
        printf("%u %u\n", (unsigned)capture->last_reopened,
               (unsigned)reopened_medium.nonce_record.reserved_generation);
    }
    return fgetc(stdin) == EOF && !ferror(stdin) && !ferror(stdout);
}

#ifdef VOS_STORAGE_FIXED_TYPED_PIO
/* Exercise cold reopen through the ordinary PIO binding. Both stores
 * authenticate their live values before the first repair command. */
static int repair_replacement(void)
{
    const struct vos_storage_typed_device_profile placed = version_profile();
    const uint32_t slots[] = {VOS_CRYPTO_DOMAIN_SYSTEM, VOS_CRYPTO_DOMAIN_USER};
    REQUIRE(vos_storage_typed_plan_device(&placed, BLOCK, 64u, layouts));
    for (uint32_t index = 0u; index < VOS_STORAGE_TYPED_DEVICE_STORES; ++index) {
        struct capture *capture = &captures[index];
        const uint64_t domain = placed.stores[index].domain_id;
        capture->crypto_slot = slots[index];
        capture->prefix_crypto = &crypto;
        capture->index = index;
        capture->acknowledged = 3u;
        capture->newest = 3u;
        capture->key = (struct vos_storage_typed_key){.domain = domain, .object = 7u, .version = 1u};
        capture->pio = (struct vos_storage_typed_pio){
            .device = &device, .profile = &placed, .store_index = index,
            .snapshot = capture->snapshot, .encoding = capture->encoded,
            .volume_bytes = sizeof(capture->snapshot), .extent_backing = capture->extents,
            .extent_length = placed.stores[index].extent_bytes
        };
        REQUIRE(fread(capture->durable, 1u, VOLUME, stdin) == VOLUME &&
                reset_and_bind(index) && reopen_pio(capture) &&
                stores[index].committed_generation == 3u && media[index].journal_reusable == 1u &&
                media[index].nonce_record.reserved_generation == 3u);
        for (uint32_t version = 1u; version <= 2u; ++version) {
            struct vos_storage_typed_key key = capture->key;
            key.version = version;
            uint8_t data[sizeof(payload)];
            size_t length = 0u;
            REQUIRE(vos_storage_typed_read_pio(&capture->pio, &stores[index], domain, &key,
                                               data, sizeof(data), &length) &&
                    length == sizeof(data) && memcmp(data, version == 1u ? payload : replacement, length) == 0);
        }
        REQUIRE(capture->changed_blocks == 0u && capture->flushes == 0u);
    }
    REQUIRE(fgetc(stdin) == EOF && !ferror(stdin));
    publication_trace = stdout;
    for (uint32_t index = 0u; index < VOS_STORAGE_TYPED_DEVICE_STORES; ++index) {
        REQUIRE(reset_and_bind(index) && vos_storage_typed_pio_persist_bound(&stores[index]));
    }
    publication_trace = NULL;
    /* Discard volatile state, then reuse the recovered journal for deletion. */
    for (uint32_t index = 0u; index < VOS_STORAGE_TYPED_DEVICE_STORES; ++index) {
        struct capture *capture = &captures[index];
        struct vos_storage_typed_key next = capture->key;
        next.version = 2u;
        REQUIRE(reset_and_bind(index) && reopen_pio(capture) &&
                publish_edit(capture, &capture->pio, &stores[index], &next, NULL) &&
                capture->acknowledged == 4u &&
                fwrite(capture->durable, 1u, VOLUME, stdout) == VOLUME);
    }
    return fflush(stdout) == 0 && !ferror(stdout);
}
#endif

static int version_controls(uint32_t index, uint32_t slot, enum edit change)
{
    const struct vos_storage_typed_device_profile placed = version_profile();
    const struct vos_storage_typed_device_store_profile *part = &placed.stores[index];
    REQUIRE(vos_storage_typed_plan_device(&placed, BLOCK, 64u, layouts));
    struct capture *capture = &captures[index];
    memset(capture, 0, sizeof(*capture));
    vos_crypto_core_init(&crypto, 16u);
    REQUIRE(vos_crypto_core_unlock_domain(&crypto, slot, part->domain_id, 1u,
                                           master_key, sizeof(master_key)));
    REQUIRE(format_and_open(&placed, index, slot, VOS_STORAGE_COMMIT_ROLLBACKABLE));
    capture->key = (struct vos_storage_typed_key){.domain = part->domain_id, .object = 7u, .version = 1u};
    size_t prefix = 0u, size = 0u;
    struct resident_environment *env = map_resident_fixture(sizeof(*env), &prefix, &size);
    REQUIRE(env != MAP_FAILED);
    const int ok = version_check(capture, env, prefix, change);
    REQUIRE(munmap(env, size) == 0);
    return ok;
}

struct active_volume {
    struct resident_environment *env;
    size_t prefix, size;
    struct vos_resident_owner *owner;
    struct resident_traffic traffic;
    struct vos_resident_handle holders[VOS_RESIDENT_HOLDERS];
    uint64_t pending[VOS_RESIDENT_HOLDERS];
};

static const uint8_t third[sizeof(payload)] = "new bytes in the first reused slot";
static const uint8_t fourth[sizeof(payload)] = "new bytes in the second reused slot";
static const uint8_t *const reused_bytes[] = {third, fourth};

/* Keep both old receipts cryptographically valid across reuse. Only the
 * lifetime checks distinguish a delayed operation from a new request. */
static int reuse_versions(struct active_volume *volumes,
                          const struct vos_storage_typed_device_profile *placed,
                          uint32_t index, uint32_t slot, int controls)
{
    struct active_volume *volume = &volumes[index];
    struct capture *capture = &captures[index];
    memset(capture, 0, sizeof(*capture));
    const uint64_t domain = placed->stores[index].domain_id;
    REQUIRE(format_and_open(placed, index, slot, VOS_STORAGE_COMMIT_ROLLBACKABLE));
    const struct vos_storage_typed_pio_payload inputs[] = {
        {payload, sizeof(payload)}, {replacement, sizeof(replacement)},
        {third, sizeof(third)}, {fourth, sizeof(fourth)}
    };
    struct vos_storage_typed_tx_spec tx = {
        .op_kind = VOS_STORAGE_OP_INSERT_BATCH, .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE,
        .entry_count = sizeof(inputs) / sizeof(inputs[0])
    };
    for (size_t i = 0u; i < tx.entry_count; ++i)
        tx.entries[i].key = (struct vos_storage_typed_key){.domain = domain, .object = 7u, .version = i + 1u};
    capture->key = tx.entries[0].key;
    capture->newest = 2u;
    struct vos_storage_typed_store *store = &stores[index];
    REQUIRE(vos_storage_typed_reserve_pio(&capture->pio, store, domain, &tx, inputs, tx.entry_count));
    REQUIRE(vos_storage_typed_stage(store, domain));
    uint64_t ack = 0u;
    REQUIRE(vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack) &&
            ack == capture->newest && ack == capture->last_reopened);
    capture->acknowledged = ack;
    volume->env = map_resident_fixture(sizeof(*volume->env), &volume->prefix, &volume->size);
    struct resident_environment *env = volume->env;
    REQUIRE(env != MAP_FAILED && open_resident_service(capture, env, volumes[0].env));
    struct vos_resident_owner *owner = mapped_owner(env, volume->prefix);
    volume->owner = owner;
    volume->traffic.owner = owner;
    REQUIRE(vos_resident_init(owner, 1u, ack, UINT64_MAX, observe_resident, &volume->traffic));
    struct vos_resident_handle *holders = volume->holders;
    struct vos_resident_handle delayed[VOS_RESIDENT_HOLDERS];
    uint64_t original[VOS_RESIDENT_HOLDERS];
    struct vos_storage_typed_resident_receipt *receipts[] = {
        &env->receipt, &env->successor, &env->fresh[0], &env->fresh[1]
    };
    for (size_t i = 0u; i < tx.entry_count; ++i) {
        const uint32_t h = i % VOS_RESIDENT_HOLDERS;
        const struct vos_storage_typed_key *key = &tx.entries[i].key;
        struct vos_storage_typed_resident_receipt *receipt = receipts[i];
        if (h == 0u) {
            REQUIRE(vos_storage_typed_publish_resident_pio(
                &env->pio, &env->store, domain, key, 7u, owner, receipt));
        } else {
            REQUIRE(vos_storage_typed_replace_resident_pio(
                &env->pio, &env->store, domain, key, receipts[i - 1u], owner, receipt));
        }
        REQUIRE(owner->common.current == h && owner->common.backing[h].occupied &&
                memcmp(owner->common.backing[h].bytes, inputs[i].bytes, inputs[i].length) == 0);
        if (i == VOS_RESIDENT_HOLDERS) {
            REQUIRE(!vos_resident_admit(owner, h, domain, &receipt->identity, 0u,
                                         receipt->length, 1u, 99u, &holders[h]));
            vos_resident_grants(owner, (1u << VOS_RESIDENT_HOLDERS) - 1u);
        }
        REQUIRE(vos_resident_admit(owner, h, domain, &receipt->identity, 0u,
                                    receipt->length, 1u, 99u, &holders[h]));
        uint64_t seq = 0u;
        REQUIRE(vos_resident_begin(owner, &holders[h], domain, 0u, receipt->length, 2u, &seq));
        if (i < VOS_RESIDENT_HOLDERS) {
            delayed[h] = holders[h];
            original[h] = seq;
        } else {
            REQUIRE(seq > original[h] && holders[h].token > delayed[h].token);
            REQUIRE(vos_storage_typed_verify_retained_pio(
                receipts[h], &delayed[h].identity, inputs[h].bytes, inputs[h].length));
            REQUIRE(!vos_resident_close(owner, &delayed[h], domain));
            REQUIRE(check_transfer(owner, &delayed[h], original[h], receipts[h], NULL));
            REQUIRE(check_transfer(owner, &delayed[h], seq, receipt, NULL));
            REQUIRE(check_transfer(owner, &holders[h], original[h], receipt, NULL));
            REQUIRE(check_transfer(owner, &holders[h], seq, receipts[h], NULL));
            REQUIRE(check_transfer(owner, &holders[h], seq, receipt, inputs[i].bytes));
        }
        if (i + 1u == VOS_RESIDENT_HOLDERS) {
            REQUIRE(!vos_storage_typed_replace_resident_pio(
                &env->pio, &env->store, domain, &tx.entries[2].key, receipt, owner, &env->fresh[0]));
            REQUIRE(contain_versions(owner, env, &holders[0], original[0],
                                     &holders[1], original[1], controls));
            REQUIRE(volume->traffic.releases == VOS_RESIDENT_BACKINGS && !volume->traffic.premature &&
                    !volume->traffic.misclassified);
            REQUIRE(!vos_storage_typed_publish_resident_pio(
                &env->pio, &env->store, domain, key, 7u, owner, &env->fresh[0]));
        }
    }
    return 1;
}

enum { GUARDED_ROUNDS = 8u };
_Static_assert(VOS_STORAGE_TYPED_DEVICE_STORES == 2u, "pair of independent storage volumes");

/* Both domains have outstanding transfers when the reset cuts begin. */
static int paired_reads(struct active_volume *volumes)
{
    struct resident_environment *service = volumes[0].env;
    uint32_t reads[VOS_STORAGE_TYPED_DEVICE_STORES];
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        struct active_volume *v = &volumes[i];
        REQUIRE(v->env->store.crypto == &service->crypto && v->env->pio.device == &service->device);
        v->traffic = (struct resident_traffic){.owner = v->owner};
        reads[i] = captures[i].reads;
        REQUIRE(mprotect(v->env, v->prefix, PROT_READ) == 0);
        REQUIRE(rejects_silent_store(&v->owner->common.next_token) &&
                rejects_silent_store(&v->env->store.committed_generation) &&
                rejects_silent_store(&v->env->fresh[1].identity.version));
    }
    REQUIRE(rejects_silent_store(&service->crypto.rot_epoch_counter));
    for (size_t round = 0u; round <= GUARDED_ROUNDS; ++round) {
        for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
            for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
                struct active_volume *v = &volumes[i];
                const struct vos_resident_handle *handle = &v->holders[h];
                REQUIRE(vos_resident_begin(v->owner, handle, handle->identity.domain, 0u,
                                           handle->length, 5u, &v->pending[h]));
                if (round == GUARDED_ROUNDS) continue;
                REQUIRE(check_transfer(v->owner, handle, v->pending[h],
                                       &volumes[1u - i].env->fresh[h], NULL));
                REQUIRE(check_transfer(v->owner, handle, v->pending[h],
                                       &v->env->fresh[h], reused_bytes[h]));
                const size_t count = round * VOS_RESIDENT_HOLDERS + h + 1u;
                REQUIRE(matches_traffic(&v->traffic, count, count * sizeof(payload)));
            }
        }
    }
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        REQUIRE(captures[i].reads == reads[i]);
        REQUIRE(mprotect(volumes[i].env, volumes[i].prefix, PROT_READ | PROT_WRITE) == 0);
    }
    return 1;
}

static int recover_one(struct active_volume *volumes, uint32_t index, uint32_t cut)
{
    struct active_volume *victim = &volumes[index];
    struct active_volume *peer = &volumes[1u - index];
    struct resident_environment *service = volumes[0].env;
    struct resident_environment *env = victim->env;
    struct capture *capture = &captures[index];
    const uint64_t domain = capture->key.domain;
    const uint64_t epoch = env->pio.open_epoch;
    const struct capture *other_volume = &captures[1u - index];
    const uint32_t peer_reads = other_volume->reads;
    const uint32_t peer_writes = other_volume->changed_blocks;
    const uint32_t peer_flushes = other_volume->flushes;
    uint8_t peer_image[VOLUME];
    memcpy(peer_image, other_volume->durable, sizeof(peer_image));
    const uint32_t reads = capture->reads;
    const uint32_t writes = capture->changed_blocks;
    const uint32_t flushes = capture->flushes;
    REQUIRE(vos_resident_crash(victim->owner, 2u));
    service->bus.index = index;
    /* Lose a read acknowledgement. Until device reset even a
     * peer with an intact checkpoint must withhold its resident reply. */
    const uint32_t blocks = profile.stores[index].block_count;
    capture->fail_read_ack_at = reads + cut;
    REQUIRE(!vos_storage_typed_open_pio(&env->pio, &env->medium, &env->store,
                                        &service->crypto, capture->crypto_slot));
    REQUIRE(service->device.requires_reset && !env->store.open && capture->reads == reads + cut &&
            !capture->fail_read_ack_at && env->pio.open_epoch == epoch);
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        REQUIRE(check_transfer(peer->owner, &peer->holders[h], peer->pending[h],
                               &peer->env->fresh[h], NULL));
        REQUIRE(peer->owner->pending[h].active);
    }
    service->bus = (struct device_fixture){.index = index};
    const struct vos_storage_pio_bus bus = {
        .context = &service->bus, .load = load_register, .store = store_register
    };
    REQUIRE(vos_storage_pio_bind(&service->device, &bus, BLOCK, 64u, 2u) == VOS_STORAGE_PIO_OK);
    REQUIRE(vos_storage_typed_open_pio(&env->pio, &env->medium, &env->store,
                                       &service->crypto, capture->crypto_slot));
    REQUIRE(env->pio.open_epoch == epoch + 1u && env->store.committed_generation == capture->acknowledged);
    struct vos_resident_owner successor;
    REQUIRE(vos_resident_init(&successor, 2u, capture->acknowledged, UINT64_MAX, NULL, NULL));
    struct vos_storage_typed_resident_receipt admitted[VOS_RESIDENT_HOLDERS] = {0};
    const struct vos_storage_typed_resident_receipt *first = &env->fresh[0];
    /* Substitute authenticated ciphertext for the identical plaintext in
     * the other domain. The peer's in-flight work remains deliverable. */
    const size_t block = layouts[index].extents.first_block + 2u;
    const size_t other = layouts[1u - index].extents.first_block + 2u;
    uint8_t *bytes = capture->durable + block * BLOCK;
    uint8_t original[BLOCK];
    memcpy(original, bytes, sizeof(original));
    memcpy(bytes, other_volume->durable + other * BLOCK, BLOCK);
    REQUIRE(memcmp(original, bytes, BLOCK) != 0);
    REQUIRE(!vos_storage_typed_publish_resident_pio(
        &env->pio, &env->store, domain, &first->key, 7u, &successor, &admitted[0]));
    REQUIRE(!successor.common.backing[0].occupied && admitted[0].store == NULL);
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        struct vos_storage_typed_resident_receipt *old = &env->fresh[h];
        REQUIRE(!vos_storage_typed_verify_retained_pio(old, &old->identity, reused_bytes[h], old->length));
        REQUIRE(check_transfer(victim->owner, &victim->holders[h], victim->pending[h], old, NULL));
        REQUIRE(check_transfer(peer->owner, &peer->holders[h], peer->pending[h],
                               &peer->env->fresh[h], reused_bytes[h]));
    }
    memcpy(bytes, original, sizeof(original));
    REQUIRE(vos_storage_typed_open_pio(&env->pio, &env->medium, &env->store,
                                       &service->crypto, capture->crypto_slot));
    REQUIRE(env->pio.open_epoch == epoch + 2u && env->store.committed_generation == capture->acknowledged);
    REQUIRE(vos_storage_typed_publish_resident_pio(
        &env->pio, &env->store, domain, &first->key, 7u, &successor, &admitted[0]));
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
        struct vos_storage_typed_resident_receipt *old = &env->fresh[h];
        if (h != 0u)
            REQUIRE(vos_storage_typed_replace_resident_pio(
                &env->pio, &env->store, domain, &old->key, &admitted[0], &successor, &admitted[h]));
        REQUIRE(memcmp(old->identity.root, admitted[h].identity.root, sizeof(old->identity.root)) != 0);
        struct vos_resident_handle handle;
        uint64_t seq = 0u;
        REQUIRE(vos_resident_admit(&successor, h, domain, &admitted[h].identity, 0u,
                                    old->length, 1u, 99u, &handle));
        REQUIRE(vos_resident_begin(&successor, &handle, domain, 0u, handle.length, 2u, &seq));
        REQUIRE(check_transfer(&successor, &victim->holders[h], seq, &admitted[h], NULL));
        REQUIRE(check_transfer(&successor, &handle, seq, old, NULL));
        REQUIRE(check_transfer(&successor, &handle, seq, &admitted[h], reused_bytes[h]));
        const struct vos_resident_backing *closed = &victim->owner->common.backing[h];
        REQUIRE(closed->occupied && !closed->accepting &&
                memcmp(closed->bytes, reused_bytes[h], sizeof(payload)) == 0);
    }
    REQUIRE(capture->reads == reads + cut + 2u * blocks + 3u);
    REQUIRE(capture->changed_blocks == writes && capture->flushes == flushes);
    const size_t deliveries = (GUARDED_ROUNDS + 1u) * VOS_RESIDENT_HOLDERS;
    REQUIRE(matches_traffic(&peer->traffic, deliveries, deliveries * sizeof(payload)));
    REQUIRE(other_volume->reads == peer_reads && other_volume->changed_blocks == peer_writes &&
            other_volume->flushes == peer_flushes &&
            memcmp(peer_image, other_volume->durable, sizeof(peer_image)) == 0);
    return 1;
}

static int reuse_campaign(int controls)
{
    static const uint32_t slots[] = {VOS_CRYPTO_DOMAIN_SYSTEM, VOS_CRYPTO_DOMAIN_USER};
    struct vos_storage_typed_device_profile placed = profile;
    struct active_volume volumes[VOS_STORAGE_TYPED_DEVICE_STORES] = {0};
    vos_crypto_core_init(&crypto, 16u);
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        struct vos_storage_typed_device_store_profile *part = &placed.stores[i];
        part->geometry = (struct vos_node_geometry){.fan = 4u, .arena_nodes = 2u, .block_bytes = 608u};
        part->redo_frames = 1u;
        part->extent_bytes = 4u * BLOCK;
        REQUIRE(vos_crypto_core_unlock_domain(
            &crypto, slots[i], part->domain_id, 1u, master_key, sizeof(master_key)));
    }
    REQUIRE(vos_storage_typed_plan_device(&placed, BLOCK, 64u, layouts));
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i)
        REQUIRE(reuse_versions(volumes, &placed, i, slots[i], controls));
    REQUIRE(paired_reads(volumes));
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        for (uint32_t cut = 1u; cut <= placed.stores[i].block_count; ++cut) {
            const pid_t child = fork();
            REQUIRE(child >= 0);
            if (child == 0) _exit(recover_one(volumes, i, cut) ? 0 : 1);
            int status = 0;
            REQUIRE(waitpid(child, &status, 0) == child);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "paired recovery failed at volume %u read %u\n", i, cut);
                return 0;
            }
        }
    }
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i)
        REQUIRE(munmap(volumes[i].env, volumes[i].size) == 0);
    puts("paired resident recovery: reset, authenticated readmission and peer isolation");
    return 1;
}

static int exercise(uint32_t index, uint32_t crypto_slot, uint32_t mode)
{
    REQUIRE(format_and_open(&profile, index, crypto_slot, mode));
    struct capture *capture = &captures[index];
    struct vos_storage_typed_store *store = &stores[index];
    struct vos_storage_typed_medium *medium = &media[index];
    const struct vos_storage_typed_device_store_profile *part = &profile.stores[index];
    const uint64_t domain = part->domain_id;
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    const struct vos_storage_typed_tx_spec compact = {
        .op_kind = VOS_STORAGE_OP_COMPACT,
        .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE
    };
    const uint32_t writes_before_binding_check = capture->changed_blocks;
    const uint32_t flushes_before_binding_check = capture->flushes;
    const uint64_t generation_before_binding_check = medium->nonce_record.reserved_generation;
    const uint32_t snapshots_before_binding_check = medium->checkpoint.snapshot_count;
    store->persistence = NULL;
    REQUIRE(!vos_storage_typed_reserve(store, domain, &compact));
    REQUIRE(!vos_storage_typed_retain_snapshot(store, domain, store->committed_generation));
    store->persistence = &capture->pio;
    capture->pio.bound_store = NULL;
    REQUIRE(!vos_storage_typed_reserve(store, domain, &compact));
    REQUIRE(!vos_storage_typed_retain_snapshot(store, domain, store->committed_generation));
    capture->pio.bound_store = store;
    REQUIRE(store->open && !store->attempt.reserved &&
            capture->changed_blocks == writes_before_binding_check &&
            capture->flushes == flushes_before_binding_check &&
            medium->nonce_record.reserved_generation == generation_before_binding_check &&
            medium->checkpoint.snapshot_count == snapshots_before_binding_check);
#endif
    static struct vos_storage_typed_tx_spec tx;
    memset(&tx, 0, sizeof(tx));
    tx.op_kind = VOS_STORAGE_OP_INSERT_BATCH;
    tx.commit_mode = mode;
    tx.entry_count = mode == VOS_STORAGE_COMMIT_FRESH ? 2u : 3u;
    tx.fresh_region_id = 0xabcd;
    tx.fresh_region_version = 1u;
    struct vos_storage_typed_pio_payload payloads[] = {
        {payload, sizeof(payload)}, {payload, sizeof(payload)}, {0}
    };
    for (size_t i = 0u; i < tx.entry_count; ++i) {
        struct vos_typed_tree_entry *entry = &tx.entries[i];
        entry->key = (struct vos_storage_typed_key) {
            domain, 0x1122334455667788, 0x8877665544332211, 0xfedcba9876543220 + i,
            0x9988776655443322, 0x2000300040005000
        };
    }
    if (tx.entry_count == 3u) {
        tx.entries[2].key = tx.entries[1].key;
        ++tx.entries[2].key.attribute;
    }
    capture->key = tx.entries[0].key;
    capture->newest = 2u;
    uint64_t ack = 0u;
    REQUIRE(!vos_storage_typed_reserve_pio(&capture->pio, store, domain, &tx,
                                           payloads, tx.entry_count));
    REQUIRE(!store->attempt.reserved && medium->nonce_record.reserved_generation == 1u &&
            capture->changed_blocks == 0u && capture->flushes == 0u);
    payloads[1] = (struct vos_storage_typed_pio_payload){0};
    REQUIRE(vos_storage_typed_reserve_pio(&capture->pio, store, domain, &tx,
                                          payloads, tx.entry_count));
    REQUIRE(capture->durable[16] == 2u && capture->durable[31u * BLOCK] == 0u &&
            capture->changed_blocks == 1u && capture->flushes == 1u);
    for (size_t i = 0u; i < tx.entry_count; ++i) {
        const struct vos_storage_extent *extent = &store->attempt.spec.entries[i].extent;
        REQUIRE(extent->generation == 2u && extent->block_address == part->first_block + 31u &&
                extent->node_id == VOS_NODE_NONCE_MAX_ID - i);
    }
    REQUIRE(vos_storage_typed_stage(store, domain));
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    const uint32_t journal_count = medium->journal_count;
    const uint32_t writes_after_stage = capture->changed_blocks;
    const uint32_t flushes_after_stage = capture->flushes;
    store->persistence = NULL;
    REQUIRE(!vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack));
    store->persistence = &capture->pio;
    capture->pio.bound_store = NULL;
    REQUIRE(!vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack));
    capture->pio.bound_store = store;
    REQUIRE(ack == 0u && store->open && store->attempt.reserved &&
            medium->journal_count == journal_count &&
            capture->changed_blocks == writes_after_stage &&
            capture->flushes == flushes_after_stage);
#endif
    if (mode == VOS_STORAGE_COMMIT_FRESH) {
        REQUIRE(vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack) && ack == 2u);
        capture->acknowledged = ack;
    } else {
        REQUIRE(!vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_BEFORE_ACK, &ack));
        REQUIRE(ack == 0u && capture->durable[BLOCK + 12u] == 0u);
        REQUIRE(reset_and_bind(index) && reopen_pio(capture));
        REQUIRE(store->committed_generation == 2u && medium->journal_reusable == 1u);
    }
    REQUIRE(observe_prefix(capture));
    REQUIRE(live_read_controls(capture, &tx.entries[1].key));
    const uint8_t *journal_state = capture->durable + BLOCK;
    const uint8_t *checkpoint = capture->durable + 2u * BLOCK;
    const uint8_t *redo = capture->durable + 20u * BLOCK;
    REQUIRE(memcmp(journal_state, "VOSTJST1", 8u) == 0);
    REQUIRE(memcmp(checkpoint, "VOSTCHK1", 8u) == 0 && checkpoint[32] == 2u);
    REQUIRE(memcmp(redo, "VOSTJFR1", 8u) == 0 && redo[24] == 2u);
    if (mode == VOS_STORAGE_COMMIT_FRESH) {
        const uint8_t expected[48] = {
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x20,
            0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x20, 0x00, 0x30, 0x00, 0x40, 0x00, 0x50, 0x00
        };
        REQUIRE(checkpoint[224] == 2u && memcmp(checkpoint + 228u, expected, sizeof(expected)) == 0);
        REQUIRE(checkpoint[228u + sizeof(expected) + 31u] == 0x21u);
        REQUIRE(capture->seal_boundaries == 1u && reopened_medium.checkpoint.sealed_epoch != 0u);
    } else {
        REQUIRE(redo[448u + 32u] == 1u && redo[896u + 32u] == 2u);
        memset(&tx, 0, sizeof(tx));
        tx.op_kind = VOS_STORAGE_OP_COMPACT;
        capture->newest = 3u;
        REQUIRE(vos_storage_typed_reserve(store, domain, &tx));
        REQUIRE(vos_storage_typed_stage(store, domain));
        REQUIRE(vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack) && ack == 3u);
        capture->acknowledged = ack;
        capture->newest = ack + 1u;
        REQUIRE(vos_storage_typed_reserve(store, domain, &tx));
        REQUIRE(vos_storage_typed_stage(store, domain));
        uint64_t refused_ack = 999u;
        REQUIRE(!vos_storage_typed_publish(
            store, domain, VOS_STORAGE_CUT_BEFORE_CHECKPOINT, &refused_ack));
        REQUIRE(refused_ack == 999u && capture->durable[BLOCK + 12u] == 0u);
        REQUIRE(reset_and_bind(index) && reopen_pio(capture));
        REQUIRE(store->committed_generation == ack && medium->journal_count == 0u &&
                medium->journal_reusable == 1u);
        REQUIRE(vos_storage_typed_reserve(store, domain, &tx));
        REQUIRE(capture->durable[BLOCK + 12u] == 1u);
        REQUIRE(reset_and_bind(index) && reopen_pio(capture));
        REQUIRE(store->committed_generation == ack &&
                medium->nonce_record.reserved_generation == ack + 2u);
        const unsigned writes = capture->changed_blocks;
        const unsigned flushes = capture->flushes;
        capture->fail_write_ack = 1u;
        REQUIRE(!vos_storage_typed_retain_snapshot(store, domain, ack));
        REQUIRE(!store->open && device.requires_reset &&
                capture->changed_blocks == writes + 1u && capture->flushes == flushes);
        uint8_t unused[BLOCK];
        REQUIRE(vos_storage_pio_read(&device, part->first_block, unused, sizeof(unused)) ==
                VOS_STORAGE_PIO_RESET_REQUIRED);
        REQUIRE(reset_and_bind(index) && reopen_pio(capture));
        REQUIRE(store->committed_generation == ack && medium->checkpoint.snapshot_count == 0u);
        capture->fail_flush = 1u;
        REQUIRE(!vos_storage_typed_retain_snapshot(store, domain, ack));
        REQUIRE(!store->open && !device.requires_reset && capture->flushes == flushes + 1u);
        REQUIRE(reopen_pio(capture));
        REQUIRE(vos_storage_typed_retain_snapshot(store, domain, ack));
        REQUIRE(observe_prefix(capture) && reopened_medium.checkpoint.snapshot_count == 1u &&
                reopened_medium.checkpoint.snapshots[0] == ack);
    }
    return resident_read_controls(capture);
}

static int misplaced_read_controls(uint32_t index)
{
    struct capture *capture = &captures[index];
    struct vos_storage_typed_store *store = &stores[index];
    const uint64_t domain = capture->key.domain;
    const uint32_t peer = 1u - index;
    const uint8_t *wrong = captures[peer].durable + layouts[peer].extents.first_block * BLOCK;
    const uint8_t *expected = capture->durable + layouts[index].extents.first_block * BLOCK;
    REQUIRE(memcmp(expected, wrong, sizeof(payload)) != 0);
    REQUIRE(reset_and_bind(index) && reopen_pio(capture));
    const uint32_t reads = capture->reads;
    const uint32_t writes = capture->changed_blocks;
    uint8_t output[sizeof(payload)];
    uint8_t untouched[sizeof(output)];
    memset(untouched, 0xa5, sizeof(untouched));
    memcpy(output, untouched, sizeof(output));
    size_t length = 999u;

    /* Return the peer's intact ciphertext for the same plaintext with DONE.
     * The ordinary command ACK clears the substitution. */
    fixture.misplaced_read = wrong;
    REQUIRE(!vos_storage_typed_read_pio(
        &capture->pio, store, domain, &capture->key, output, sizeof(output), &length));
    REQUIRE(capture->reads == reads + 1u && memcmp(capture->encoded, wrong, BLOCK) == 0);
    REQUIRE(length == 999u && memcmp(output, untouched, sizeof(output)) == 0);
    REQUIRE(store->open && !device.requires_reset && fixture.status == STATUS_IDLE);
    REQUIRE(vos_storage_typed_read_pio(
        &capture->pio, store, domain, &capture->key, output, sizeof(output), &length));
    REQUIRE(length == sizeof(payload) && memcmp(output, payload, length) == 0);
    REQUIRE(capture->reads == reads + 2u && capture->changed_blocks == writes);
    return 1;
}

static int refusal_controls(void)
{
    struct capture *system = &captures[0];
    struct capture *user = &captures[1];
    REQUIRE(memcmp(media[0].checkpoint.root_digest, media[1].checkpoint.root_digest,
                   VOS_CRYPTO_DIGEST_BYTES) != 0);
    struct vos_storage_extent extents[VOS_STORAGE_TYPED_DEVICE_STORES];
    REQUIRE(vos_storage_typed_lookup(&stores[0], profile.stores[0].domain_id, &system->key,
                                     &extents[0]) == VOS_TREE_FOUND);
    REQUIRE(vos_storage_typed_lookup(&stores[1], profile.stores[1].domain_id, &user->key,
                                     &extents[1]) == VOS_TREE_FOUND);
    REQUIRE(memcmp(extents[0].content_digest, extents[1].content_digest, VOS_CRYPTO_DIGEST_BYTES) != 0);
    for (uint32_t i = 0u; i < VOS_STORAGE_TYPED_DEVICE_STORES; ++i) {
        REQUIRE(extents[i].block_address == profile.stores[i].first_block + layouts[i].extents.first_block);
        REQUIRE(misplaced_read_controls(i));
    }
    REQUIRE(!vos_storage_typed_reopen_device_store(
        &profile, 0u, user->durable, VOLUME, &reopened_medium, &reopened_store, &crypto,
        system->crypto_slot) && !reopened_store.open);
    uint8_t corrupted[VOLUME];
    memcpy(corrupted, user->committed_redo, sizeof(corrupted));
    corrupted[20u * BLOCK + 101u] ^= 0x55u;
    REQUIRE(!vos_storage_typed_reopen_device_store(
        &profile, 1u, corrupted, VOLUME, &reopened_medium, &reopened_store, &crypto,
        user->crypto_slot) && !reopened_store.open);
    memcpy(corrupted, user->durable, sizeof(corrupted));
    corrupted[2u * BLOCK + 511u] = 1u;
    REQUIRE(vos_storage_typed_reopen_device_store(
        &profile, 1u, corrupted, VOLUME, &reopened_medium, &reopened_store, &crypto,
        user->crypto_slot) && reopened_store.committed_generation == 2u);
    corrupted[6u * BLOCK + 511u] = 1u;
    REQUIRE(!vos_storage_typed_reopen_device_store(
        &profile, 1u, corrupted, VOLUME, &reopened_medium, &reopened_store, &crypto,
        user->crypto_slot) && !reopened_store.open);
    memcpy(corrupted, user->durable, sizeof(corrupted));
    corrupted[31u * BLOCK + 5u] ^= 0x81u;
    uint8_t result[sizeof(payload)];
    uint8_t untouched[sizeof(result)];
    memset(result, 0xa5, sizeof(result));
    memcpy(untouched, result, sizeof(result));
    size_t length = 999u;
    REQUIRE(!vos_storage_typed_read_device_extent(
        &profile, 1u, &stores[1], &user->key, corrupted, VOLUME, result, sizeof(result), &length));
    REQUIRE(length == 999u && memcmp(result, untouched, sizeof(result)) == 0);
    memset(user->encoded, 0xa5, sizeof(user->encoded));
    memcpy(corrupted, user->encoded, sizeof(corrupted));
    media[1].checkpoint.snapshot_count = 2u;
    REQUIRE(!vos_storage_typed_encode_device_store(
        &profile, 1u, &media[1], user->extents, user->pio.extent_length, user->encoded, VOLUME));
    REQUIRE(memcmp(corrupted, user->encoded, VOLUME) == 0);
    return 1;
}

static int zeroed_extent_controls(struct capture *capture,
                                  const struct vos_storage_typed_tx_spec *tx,
                                  const struct vos_storage_typed_pio_payload *input)
{
    /* Force the allocator to rely on authenticated leaves alone. */
    struct vos_storage_typed_store *store = &stores[capture->index];
    uint8_t *bytes = capture->durable + layouts[capture->index].extents.first_block * BLOCK;
    const size_t length = capture->pio.extent_length;
    const unsigned writes = capture->changed_blocks;
    uint8_t saved[sizeof(capture->extents)];
    memcpy(saved, bytes, length);
    memset(bytes, 0, length);
    REQUIRE(reopen_pio(capture) && capture->pio.protected_extent_bytes == length);
    REQUIRE(!vos_storage_typed_reserve_pio(&capture->pio, store, tx->key.domain, tx, input, 1u));
    REQUIRE(store->open && !store->attempt.reserved && capture->changed_blocks == writes);
    memcpy(bytes, saved, length);
    REQUIRE(reopen_pio(capture) && observe_prefix(capture));
    return 1;
}

static int retained_delete_controls(struct capture *capture,
                                    const struct vos_storage_typed_key *key,
                                    const struct vos_storage_typed_pio_payload *original)
{
    struct vos_storage_typed_store *store = &stores[capture->index];
    const struct vos_storage_typed_medium *medium = store->medium;
    const uint64_t retained = store->committed_generation;
    const uint64_t root = store->committed_root;
    /* A signed snapshot update changes the checkpoint at the same root
     * and generation, while this admitted read is pending. */
    struct vos_resident_owner owner;
    struct vos_storage_typed_resident_receipt receipt;
    struct vos_resident_handle handle;
    uint64_t sequence = 0u;
    REQUIRE(vos_resident_init(&owner, 1u, retained, UINT64_MAX, NULL, NULL));
    REQUIRE(vos_storage_typed_publish_resident_pio(
        &capture->pio, store, key->domain, key, 7u, &owner, &receipt));
    REQUIRE(vos_resident_admit(&owner, 0u, key->domain, &receipt.identity, 0u,
                               original->length, 1u, 99u, &handle));
    REQUIRE(vos_resident_begin(&owner, &handle, key->domain, 0u, 1u, 2u, &sequence));
    REQUIRE(vos_storage_typed_verify_resident_pio(
        &receipt, &handle.identity, original->bytes, original->length));
    REQUIRE(vos_storage_typed_retain_snapshot(store, key->domain, retained));
    REQUIRE(store->committed_generation == retained && store->committed_root == root);
    struct vos_storage_extent committed;
    REQUIRE(vos_storage_typed_lookup(store, key->domain, key, &committed) == VOS_TREE_FOUND);
    uint8_t refused = 0xa5u;
    size_t refused_length = 999u;
    REQUIRE(!vos_resident_complete(&owner, &handle, key->domain, sequence, 3u,
                                    VERIFY_EXACT, &receipt,
                                    &refused, 1u, &refused_length));
    REQUIRE(refused == 0xa5u && refused_length == 999u && owner.pending[0].active);
    REQUIRE(vos_resident_close(&owner, &handle, key->domain));
    const struct vos_storage_typed_tx_spec deletion = {
        .op_kind = VOS_STORAGE_OP_DELETE, .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE,
        .key = *key
    };
    /* Fail the redo flush, then interrupt on either side of checkpoint publication. */
    const uint32_t cuts[] = {
        VOS_STORAGE_CUT_NONE, VOS_STORAGE_CUT_BEFORE_CHECKPOINT, VOS_STORAGE_CUT_BEFORE_ACK
    };
    for (size_t i = 0u; i < sizeof(cuts) / sizeof(cuts[0]); ++i) {
        capture->newest = medium->nonce_record.reserved_generation + 1u;
        REQUIRE(vos_storage_typed_reserve(store, key->domain, &deletion));
        REQUIRE(vos_storage_typed_stage(store, key->domain));
        uint64_t ack = 999u;
        capture->fail_flush = cuts[i] == VOS_STORAGE_CUT_NONE;
        REQUIRE(!vos_storage_typed_publish(store, key->domain, cuts[i], &ack));
        REQUIRE(ack == 999u && !medium->journal_reusable && medium->journal_count != 0u);
        if (cuts[i] == VOS_STORAGE_CUT_NONE) {
            REQUIRE(!capture->fail_flush && !store->open &&
                    capture->last_flushed_writes < capture->changed_blocks);
        } else {
            REQUIRE(store->open && capture->last_flushed_writes == capture->changed_blocks);
        }
        REQUIRE(reset_and_bind(capture->index) && reopen_pio(capture));
        const struct vos_storage_typed_checkpoint *cp = &medium->checkpoint;
        REQUIRE(cp->snapshot_count == 1u && cp->snapshots[0] == retained);
        REQUIRE(medium->journal_reusable && medium->nonce_record.reserved_generation == capture->newest);
        const uint32_t reads = capture->reads;
        uint8_t output[sizeof(capture->extents)];
        uint8_t untouched[sizeof(output)];
        memset(untouched, 0xa5, sizeof(untouched));
        memcpy(output, untouched, sizeof(output));
        size_t length = 999u;
        const int released = vos_storage_typed_read_pio(
            &capture->pio, store, key->domain, key, output, sizeof(output), &length);
        if (cuts[i] != VOS_STORAGE_CUT_BEFORE_ACK) {
            REQUIRE(store->committed_generation == retained && store->committed_root == root &&
                    cp->dead_count == 0u);
            REQUIRE(released && length == original->length &&
                    memcmp(output, original->bytes, length) == 0);
        } else {
            REQUIRE(store->committed_generation == capture->newest && cp->dead_count == 1u &&
                    cp->deadlist[0].node_id == root && cp->deadlist[0].birth_generation == retained);
            struct vos_storage_extent extent = {0};
            REQUIRE(vos_storage_typed_lookup(store, key->domain, key, &extent) == VOS_TREE_MISSING);
            REQUIRE(!released && capture->reads == reads && length == 999u &&
                    memcmp(output, untouched, sizeof(output)) == 0);
        }
    }
    return 1;
}

static int placed_extent_controls(void)
{
    struct vos_storage_typed_device_profile placed = profile;
    struct vos_storage_typed_device_store_profile *part = &placed.stores[0];
    part->redo_frames = 2u;
    part->extent_bytes = 3u * BLOCK - 9u;
    REQUIRE(vos_storage_typed_plan_device(&placed, BLOCK, 64u, layouts));
    struct capture *capture = &captures[0];
    memset(capture, 0, sizeof(*capture));
    const uint8_t master_key[32] = {0x51u, 0xc9u};
    vos_crypto_core_init(&crypto, 16u);
    REQUIRE(vos_crypto_core_unlock_domain(&crypto, VOS_CRYPTO_DOMAIN_SYSTEM,
                                           part->domain_id, 1u, master_key, sizeof(master_key)));
    REQUIRE(format_and_open(&placed, 0u, VOS_CRYPTO_DOMAIN_SYSTEM, VOS_STORAGE_COMMIT_ROLLBACKABLE));
    struct vos_storage_typed_store *store = &stores[0];
    static struct vos_storage_typed_tx_spec tx = {
        .op_kind = VOS_STORAGE_OP_INSERT, .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE
    };
    tx.key = (struct vos_storage_typed_key){.domain = part->domain_id, .object = 1u, .version = 1u};
    capture->key = tx.key;
    struct vos_storage_typed_pio_payload input = {payload, sizeof(payload)};
    uint64_t ack = 0u;
    capture->newest = 2u;
    REQUIRE(vos_storage_typed_reserve_pio(&capture->pio, store, part->domain_id, &tx, &input, 1u));
    REQUIRE(vos_storage_typed_stage(store, part->domain_id));
    REQUIRE(vos_storage_typed_publish(store, part->domain_id, VOS_STORAGE_CUT_NONE, &ack) && ack == 2u);
    capture->acknowledged = ack;
    REQUIRE(reset_and_bind(0u) && reopen_pio(capture));
    const size_t block = layouts[0].extents.first_block;
    uint8_t first[BLOCK];
    memcpy(first, capture->durable + block * BLOCK, sizeof(first));
    uint8_t next[2u * BLOCK - 9u];
    for (size_t i = 0u; i < sizeof(next); ++i) {
        next[i] = (uint8_t)i;
    }
    input = (struct vos_storage_typed_pio_payload){next, sizeof(next)};
    tx.key.object = 2u;
    capture->newest = 3u;
    REQUIRE(vos_storage_typed_reserve_pio(&capture->pio, store, part->domain_id, &tx, &input, 1u));
    REQUIRE(store->attempt.spec.extent.block_address == part->first_block + block + 1u);
    REQUIRE(vos_storage_typed_stage(store, part->domain_id));
    REQUIRE(vos_storage_typed_publish(store, part->domain_id, VOS_STORAGE_CUT_NONE, &ack) && ack == 3u);
    capture->acknowledged = ack;
    REQUIRE(reset_and_bind(0u) && reopen_pio(capture));
    REQUIRE(memcmp(first, capture->durable + block * BLOCK, sizeof(first)) == 0);
    uint8_t result[sizeof(next)];
    memset(result, 0xa5, sizeof(result));
    uint8_t untouched[sizeof(result)];
    memcpy(untouched, result, sizeof(result));
    size_t length = 999u;
    /* A valid first block must stay private if the last ciphertext byte fails. */
    const size_t last = (block + 1u) * BLOCK + sizeof(next) - 1u;
    const uint32_t before_damage = capture->reads;
    const uint32_t before_writes = capture->changed_blocks;
    capture->durable[last] ^= 0x01u;
    REQUIRE(!vos_storage_typed_read_pio(
        &capture->pio, store, part->domain_id, &tx.key, result, sizeof(result), &length));
    REQUIRE(length == 999u && memcmp(result, untouched, sizeof(result)) == 0);
    REQUIRE(capture->reads == before_damage + 2u && capture->changed_blocks == before_writes &&
            store->open && !device.requires_reset);
    REQUIRE(observe_prefix(capture));
    capture->durable[last] ^= 0x01u;

    const uint32_t reads = capture->reads;
    capture->fail_read_ack_at = reads + 2u;
    REQUIRE(!vos_storage_typed_read_pio(
        &capture->pio, store, part->domain_id, &tx.key, result, sizeof(result), &length));
    REQUIRE(capture->reads == reads + 2u && !store->open && device.requires_reset);
    REQUIRE(length == 999u && memcmp(result, untouched, sizeof(result)) == 0);
    REQUIRE(reset_and_bind(0u) && reopen_pio(capture));
    const uint32_t recovered_reads = capture->reads;
    REQUIRE(vos_storage_typed_read_pio(
        &capture->pio, store, part->domain_id, &tx.key, result, sizeof(result), &length));
    REQUIRE(capture->reads == recovered_reads + 2u);
    REQUIRE(length == sizeof(next) && memcmp(result, next, length) == 0);

    const unsigned writes = capture->changed_blocks;
    const unsigned flushes = capture->flushes;
    REQUIRE(!vos_storage_typed_reserve_pio(&capture->pio, store, part->domain_id, &tx, &input, 1u));
    REQUIRE(store->open && !store->attempt.reserved && media[0].nonce_record.reserved_generation == ack);
    capture->extents[0] ^= 0x01u;
    REQUIRE(!vos_storage_typed_retain_snapshot(store, part->domain_id, ack));
    REQUIRE(!store->open && capture->changed_blocks == writes && capture->flushes == flushes);
    REQUIRE(reopen_pio(capture) && observe_prefix(capture));

    REQUIRE(vos_storage_typed_lookup(store, part->domain_id, &tx.key, &tx.extent) == VOS_TREE_FOUND);
    REQUIRE(vos_storage_typed_reserve(store, part->domain_id, &tx));
    REQUIRE(vos_storage_typed_stage(store, part->domain_id));
    const unsigned reserved_writes = capture->changed_blocks;
    uint64_t refused_ack = 999u;
    REQUIRE(!vos_storage_typed_publish(store, part->domain_id, VOS_STORAGE_CUT_NONE, &refused_ack));
    REQUIRE(refused_ack == 999u && !store->open && capture->changed_blocks == reserved_writes);
    REQUIRE(reopen_pio(capture) && observe_prefix(capture));

    REQUIRE(zeroed_extent_controls(capture, &tx, &input));
    REQUIRE(retained_delete_controls(capture, &tx.key, &input));
    /* Only the retained leaf still names the tail. */
    REQUIRE(zeroed_extent_controls(capture, &tx, &input));
    printf("placed extents: %u changed-block prefixes, final-block corruption, lost read ACK,"
           " interrupted deletion and retained extent protection\n", capture->changed_blocks);
    return 1;
}

/* Generate actual ordered publication writes and recover the volumes read
 * back by the target controller. Both domains use rollbackable objects. */
static int target_exchange(int produce, int damaged)
{
    const uint32_t slots[] = {VOS_CRYPTO_DOMAIN_SYSTEM, VOS_CRYPTO_DOMAIN_USER};
    struct vos_storage_extent extents[VOS_STORAGE_TYPED_DEVICE_STORES];
    FILE *image = fopen(produce ? "initial.bin" : "readback.bin", produce ? "wb" : "rb");
    REQUIRE(image != NULL);
    if (produce) {
        publication_trace = fopen("publication.bin", "wb");
        REQUIRE(publication_trace != NULL);
    }
    for (uint32_t index = 0u; index < VOS_STORAGE_TYPED_DEVICE_STORES; ++index) {
        const uint64_t domain = profile.stores[index].domain_id;
        struct capture *capture = &captures[index];
        struct vos_storage_typed_store *store = &stores[index];
        REQUIRE(format_and_open(&profile, index, slots[index], VOS_STORAGE_COMMIT_ROLLBACKABLE));
        capture->key = (struct vos_storage_typed_key){.domain = domain, .object = 1u};
        if (produce) {
            REQUIRE(fwrite(capture->durable, 1u, VOLUME, image) == VOLUME);
            struct vos_storage_typed_tx_spec tx = {
                .op_kind = VOS_STORAGE_OP_INSERT,
                .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE,
                .key = capture->key
            };
            const struct vos_storage_typed_pio_payload input = {payload, sizeof(payload)};
            uint64_t ack = 0u;
            capture->newest = 2u;
            REQUIRE(vos_storage_typed_reserve_pio(&capture->pio, store, domain, &tx, &input, 1u));
            REQUIRE(vos_storage_typed_stage(store, domain));
            REQUIRE(vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_NONE, &ack) && ack == 2u);
            capture->acknowledged = ack;
            if (index == 0u) {
                /* Interrupt a subsequent delete before it can replace the acknowledged root. */
                capture->newest = 3u;
                tx.op_kind = VOS_STORAGE_OP_DELETE;
                REQUIRE(vos_storage_typed_reserve(store, domain, &tx));
                REQUIRE(vos_storage_typed_stage(store, domain));
                REQUIRE(!vos_storage_typed_publish(store, domain, VOS_STORAGE_CUT_BEFORE_CHECKPOINT, &ack));
                REQUIRE(fputc('B', publication_trace) != EOF);
            }
        } else {
            REQUIRE(fread(capture->durable, 1u, VOLUME, image) == VOLUME);
            REQUIRE(reset_and_bind(index) && reopen_pio(capture));
            REQUIRE(store->committed_generation == 2u);
            REQUIRE(vos_storage_typed_lookup(store, domain, &capture->key, &extents[index]) == VOS_TREE_FOUND);
            uint8_t output[sizeof(payload)];
            uint8_t sentinel[sizeof(payload)];
            memset(sentinel, 0xa5, sizeof(sentinel));
            memcpy(output, sentinel, sizeof(output));
            size_t length = 999u;
            const int released = vos_storage_typed_read_pio(
                &capture->pio, store, domain, &capture->key, output, sizeof(output), &length);
            if (damaged && index == 0u) {
                REQUIRE(!released && length == 999u && memcmp(output, sentinel, sizeof(output)) == 0);
            } else {
                REQUIRE(released && length == sizeof(payload) && memcmp(output, payload, length) == 0);
            }
        }
    }
    if (produce) {
        REQUIRE(fclose(publication_trace) == 0);
        publication_trace = NULL;
    } else {
        REQUIRE(fgetc(image) == EOF && !ferror(image));
        REQUIRE(memcmp(extents[0].content_digest, extents[1].content_digest, VOS_CRYPTO_DIGEST_BYTES) != 0);
    }
    return fclose(image) == 0;
}

static int version_campaign(void)
{
    REQUIRE(version_controls(0u, VOS_CRYPTO_DOMAIN_SYSTEM, NEW_VERSION));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, NEW_VERSION));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, CLOSE_FIRST));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, FRESH_SUCCESSOR));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, SECOND_COMMIT));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, REWRITE_KEY));
    REQUIRE(version_controls(1u, VOS_CRYPTO_DOMAIN_USER, DELETE_KEY));
    REQUIRE(reuse_campaign(1));
    puts("typed resident versions: guarded reads, pinned updates, invalidation, containment and native reuse");
    return 1;
}

int main(int argc, char **argv)
{
    vos_crypto_core_init(&crypto, 16u);
    if (!layout_controls() ||
        !vos_crypto_core_unlock_domain(&crypto, VOS_CRYPTO_DOMAIN_SYSTEM,
                                       profile.stores[0].domain_id, 1u, master_key, sizeof(master_key)) ||
        !vos_crypto_core_unlock_domain(&crypto, VOS_CRYPTO_DOMAIN_USER,
                                       profile.stores[1].domain_id, 1u, master_key, sizeof(master_key))) {
        return 1;
    }
    if (argc == 2 && strcmp(argv[1], "publish") == 0) {
        return target_exchange(1, 0) ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "versions") == 0) {
        return version_campaign() ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "replacement-recover") == 0) {
        return recover_replacement() ? 0 : 1;
    }
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    if (argc == 2 && strcmp(argv[1], "replacement-repair") == 0) {
        return repair_replacement() ? 0 : 1;
    }
#endif
    if (argc == 2 && (strcmp(argv[1], "resident-export") == 0 || strcmp(argv[1], "tree-export") == 0 ||
                      strcmp(argv[1], "replacement-export") == 0)) {
        export_replacement = strcmp(argv[1], "replacement-export") == 0;
        export_tree = export_replacement || strcmp(argv[1], "tree-export") == 0;
        export_resident = 1;
        return version_controls(0u, VOS_CRYPTO_DOMAIN_SYSTEM, NEW_VERSION) &&
               version_controls(1u, VOS_CRYPTO_DOMAIN_USER, NEW_VERSION) ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "reuse") == 0) {
        return reuse_campaign(1) ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "recovery") == 0) {
        return reuse_campaign(0) ? 0 : 1;
    }
    if (argc == 2 && (strcmp(argv[1], "recover") == 0 || strcmp(argv[1], "recover-corrupt") == 0)) {
        return target_exchange(0, strcmp(argv[1], "recover-corrupt") == 0) ? 0 : 1;
    }
    if (argc != 1 || !exercise(0u, VOS_CRYPTO_DOMAIN_SYSTEM, VOS_STORAGE_COMMIT_ROLLBACKABLE) ||
        !exercise(1u, VOS_CRYPTO_DOMAIN_USER, VOS_STORAGE_COMMIT_FRESH) ||
        !refusal_controls()) {
        return 1;
    }
    printf("typed PIO: %u system and %u user changed-block prefixes, %u Fresh seal boundary,"
           " lost write ACK and failed FLUSH recovered, live reads authenticated in both volumes\n",
           captures[0].changed_blocks, captures[1].changed_blocks, captures[1].seal_boundaries);
    return placed_extent_controls() && version_campaign() ? 0 : 1;
}
