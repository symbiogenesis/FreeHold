// SPDX-License-Identifier: Apache-2.0
// Host drill for [disaster recovery](../../../docs/implementation/contracts/backup-migration.md#disaster-survivable-saves).
#include "vos_backup.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *reason)
{
    if (!ok) {
        fprintf(stderr, "disaster restore: %s\n", reason);
        exit(EXIT_FAILURE);
    }
}

enum {
    SOURCE_PROFILE = 12, LOCAL_PROFILE = 37, SOURCE_LINEAGE = 901,
    LOCAL_LINEAGE = 2023, LOCAL_FLOOR = 5, LOCAL_COUNTER = 18,
    PREVIOUS = 51, LATEST = 52, FIRST_EPOCH = 100, SPENT = 433
};

static const uint8_t first_edit[] =
    "Field notes, Monday. The sample catalogue is complete. "
    "The duplicate rows were removed before the first save.";
static const uint8_t last_edit[] = "Tuesday. Approved and filed.";
static const uint8_t before_edit[] = "Tuesday. Draft.";
static const char *const domains[] = {"data-0", "data-1", "key-0", "key-1", "head-0", "head-1"};

struct ciphertext {
    uint8_t bytes[VOS_BK_MAX_OBJECT_BYTES];
    size_t length;
};

struct head {
    uint64_t lineage;
    uint64_t commit;
    uint8_t digest[VOS_BK_DIGEST_BYTES];
};

struct copies {
    struct ciphertext data[2];
    uint8_t key[2][VOS_BK_KEY_BYTES];
    unsigned key_present[2];
    struct head heads[2];
};

// The active namespace index also selects the receiving checkpoint.
struct replacement {
    struct vos_bk_device_store store;
    struct head local[2];
};

static const struct vos_bk_restore_policy policy = {
    .expected_source_profile = SOURCE_PROFILE, .local_profile_id = LOCAL_PROFILE,
    .allow_profile_mapping = 1u, .chunk_size = VOS_BK_DEFAULT_CHUNK_SIZE,
    .rule_count = 2u, .rules = {
        {.region_id = 10u, .source_schema_id = 77u, .source_schema_gen = 1u,
         .arm = VOS_BK_PLAN_SAME_SCHEMA},
        {.region_id = 20u, .source_schema_id = 77u, .source_schema_gen = 1u,
         .arm = VOS_BK_PLAN_SAME_SCHEMA}
    }
};

static struct vos_bk_consent consent_for(enum vos_bk_operation op)
{
    return (struct vos_bk_consent){
        .valid = 1u, .unlocked = 1u, .credential_verified = 1u, .op = op,
        .source_profile = SOURCE_PROFILE, .target_profile = LOCAL_PROFILE,
        .allow_profile_mapping = 1u
    };
}

static void wipe(void *ptr, size_t size)
{
    volatile uint8_t *bytes = ptr;
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = 0u;
    }
}

static void declare_fresh(struct vos_bk_device_store *store, uint32_t active)
{
    for (uint32_t cls = 0; cls <= VOS_BK_FRESH_OTHER; ++cls) {
        require(vos_bk_add_fresh_slot(store, 1000u + cls, (enum vos_bk_fresh_class)cls,
                1u, active, active, 700u + cls, 3u * active, SPENT * active) == VOS_BK_OK,
                "fresh declarations");
    }
}

static void save(const struct vos_bk_device_store *source, struct vos_bk_drbg *drbg,
                 struct copies *external)
{
    struct vos_bk_consent authorize = consent_for(VOS_BK_OP_EXPORT);
    struct vos_bk_byte_sink sink = {.buf = external->data[0].bytes, .capacity = VOS_BK_MAX_OBJECT_BYTES};
    require(vos_bk_export(source, &authorize, drbg, SOURCE_PROFILE, policy.chunk_size,
                          &sink, external->key[0]) == VOS_BK_OK &&
            authorize.consumed && sink.length != 0u, "encrypted export");
    external->data[0].length = sink.length;
    external->data[1] = external->data[0];
    memcpy(external->key[1], external->key[0], VOS_BK_KEY_BYTES);
    external->key_present[0] = 1u;
    external->key_present[1] = 1u;
    external->heads[0].lineage = SOURCE_LINEAGE;
    external->heads[0].commit = vos_bk_active_namespace(source)->generation;
    require(vos_sha256(sink.buf, sink.length, external->heads[0].digest), "head digest");
    external->heads[1] = external->heads[0];
}

static void export_then_destroy(struct copies *previous, struct copies *latest)
{
    struct vos_bk_device_store source;
    vos_bk_device_store_init(&source, SOURCE_PROFILE, PREVIOUS, 813u, 777u);
    struct vos_bk_drbg drbg = {.healthy = 1u, .counter = 14u, .seed = {0x81u, 0x12u}};
    declare_fresh(&source, 1u);
    source.slots[0].consent_grant_count = 23u;
    require(vos_bk_add_region(&source, 10u, VOS_BK_KIND_ROLLBACKABLE, VOS_BK_SCHEMA_DATA_ONLY,
            77u, 1u, first_edit, sizeof(first_edit)) == VOS_BK_OK &&
            vos_bk_add_region(&source, 20u, VOS_BK_KIND_ROLLBACKABLE, VOS_BK_SCHEMA_DATA_ONLY,
            77u, 1u, before_edit, sizeof(before_edit)) == VOS_BK_OK &&
            vos_bk_add_region(&source, 30u, VOS_BK_KIND_KEY_HANDLE, VOS_BK_SCHEMA_KEY,
            78u, 1u, drbg.seed, sizeof(drbg.seed)) == VOS_BK_OK, "source regions");
    save(&source, &drbg, previous);
    struct vos_bk_region_slot *edited = &source.slots[0].regions[1];
    memcpy(edited->payload, last_edit, sizeof(last_edit));
    edited->payload_len = sizeof(last_edit);
    source.slots[0].generation = LATEST;
    save(&source, &drbg, latest);
    wipe(&source, sizeof(source));
    wipe(&drbg, sizeof(drbg));
    require(source.slots[0].region_count == 0u && drbg.healthy == 0u, "source destruction");
    require(memcmp(previous->key[0], latest->key[0], VOS_BK_KEY_BYTES) != 0, "new object key");
}

static void personalize(struct replacement *device)
{
    vos_bk_device_store_init(&device->store, LOCAL_PROFILE, 2u, LOCAL_FLOOR, LOCAL_COUNTER);
    device->store.next_epoch = FIRST_EPOCH;
    declare_fresh(&device->store, 0u);
    device->local[0] = (struct head){.lineage = LOCAL_LINEAGE};
    device->local[1] = (struct head){0};
}

static int pristine(const struct replacement *device)
{
    const struct vos_bk_device_store *s = &device->store;
    const struct vos_bk_namespace *ns = vos_bk_active_namespace(s);
    return s->active_idx == 0u && device->local[0].commit == 0u &&
           ns != NULL && ns->profile_id == LOCAL_PROFILE && ns->generation == 2u &&
           ns->region_count == 0u && ns->consent_grant_count == 0u &&
           s->next_epoch == FIRST_EPOCH && s->rot_anti_rollback_floor == LOCAL_FLOOR &&
           s->continuing_platform_counter == LOCAL_COUNTER;
}

static int same_head(const struct head *a, const struct head *b)
{
    return a->lineage == b->lineage && a->commit == b->commit &&
           memcmp(a->digest, b->digest, VOS_BK_DIGEST_BYTES) == 0;
}

enum outcome { RESTORED, MISSING, CONFLICT, WRONG_OBJECT, UNAUTHENTICATED, DAMAGED, INTERRUPTED };

// Each head is a trusted current witness supplied independently of the object.
// Losing a domain removes its entire value before recovery sees the replicas.
static enum outcome recover(struct replacement *device, struct copies *survivors,
                            uint32_t cut_after, int damage_after_selection)
{
    const struct head *head = NULL;
    for (size_t i = 0; i < 2u; ++i) {
        const struct head *candidate = &survivors->heads[i];
        if (candidate->lineage == 0u) {
            continue;
        }
        if (candidate->lineage != SOURCE_LINEAGE || (head != NULL && !same_head(head, candidate))) {
            return CONFLICT;
        }
        head = candidate;
    }
    struct ciphertext *data = &survivors->data[survivors->data[0].length == 0u];
    const size_t key_index = survivors->key_present[0] ? 0u : 1u;
    if (head == NULL || data->length == 0u || !survivors->key_present[key_index]) {
        return MISSING;
    }
    const uint8_t *key = survivors->key[key_index];
    uint8_t digest[VOS_BK_DIGEST_BYTES];
    if (data->length > sizeof(data->bytes) || !vos_sha256(data->bytes, data->length, digest) ||
        memcmp(head->digest, digest, sizeof(digest)) != 0) {
        return WRONG_OBJECT;
    }
    struct vos_bk_device_store *store = &device->store;
    struct vos_bk_consent grant = consent_for(VOS_BK_OP_RESTORE);
    struct vos_bk_restore_ctx ctx;
    vos_bk_restore_init(&ctx);
    struct vos_bk_byte_source input = {.buf = data->bytes, .length = data->length};
    size_t cursor = 0u;
    require(vos_bk_restore_authorize(&ctx, &grant, SOURCE_PROFILE, LOCAL_PROFILE, key) == VOS_BK_OK,
            "receiver consent");
    if (vos_bk_restore_auth_manifest(&ctx, &input, SOURCE_PROFILE, policy.chunk_size, &cursor)
            != VOS_BK_OK) {
        return UNAUTHENTICATED;
    }
    if (ctx.manifest.export_gen != head->commit || ctx.manifest.region_count != policy.rule_count) {
        vos_bk_restore_discard(&ctx, store);
        return WRONG_OBJECT;
    }
    require(vos_bk_restore_plan(&ctx, store, &policy, &grant) == VOS_BK_OK, "complete restore plan");
    if (damage_after_selection) {
        data->bytes[data->length - 1u] ^= 1u;
    }
    for (uint32_t i = 0u; i < ctx.manifest.chunk_count; ++i) {
        const enum vos_bk_status rc = vos_bk_restore_stage_next_chunk(&ctx, store, &input, &cursor);
        if (rc == VOS_BK_ERR_MERKLE_PROOF) {
            return DAMAGED;
        }
        require(rc == VOS_BK_OK && pristine(device), "unpublished chunks");
        if (ctx.staged_chunks == cut_after) {
            vos_bk_restore_discard(&ctx, store);
            return INTERRUPTED;
        }
    }
    require(vos_bk_restore_complete(&ctx, &input, cursor) == VOS_BK_OK, "complete coverage");
    struct head *local = &device->local[store->staging_idx];
    local->lineage = device->local[store->active_idx].lineage;
    local->commit = device->local[store->active_idx].commit + 1u;
    memcpy(local->digest, digest, sizeof(digest));
    require(pristine(device), "checkpoint published early");
    if (cut_after == 0u) {
        vos_bk_restore_discard(&ctx, store);
        *local = (struct head){0};
        return INTERRUPTED;
    }
    require(vos_bk_restore_commit(&ctx, store, &grant) == VOS_BK_OK &&
            ctx.phase == VOS_BK_PHASE_COMMITTED && grant.consumed &&
            vos_bk_restore_commit(&ctx, store, &grant) == VOS_BK_ERR_STATE, "single publication");
    return RESTORED;
}

static void verify(const struct replacement *device, const struct head *witness)
{
    const struct vos_bk_device_store *s = &device->store;
    const struct vos_bk_namespace *ns = vos_bk_active_namespace(s);
    const struct head *local = &device->local[1];
    require(s->active_idx == 1u && !s->staging_valid && local->lineage == LOCAL_LINEAGE &&
            local->commit == 1u && !same_head(local, witness) &&
            memcmp(local->digest, witness->digest, VOS_BK_DIGEST_BYTES) == 0, "receiving lineage");
    require(ns != NULL && ns->profile_id == LOCAL_PROFILE && ns->generation == LATEST &&
            ns->region_count == 2u && ns->consent_grant_count == 0u &&
            s->rot_anti_rollback_floor == LOCAL_FLOOR &&
            s->continuing_platform_counter == LOCAL_COUNTER, "receiver authority");
    for (uint32_t i = 0u; i < ns->region_count; ++i) {
        const struct vos_bk_region_slot *r = &ns->regions[i];
        const uint8_t *expected = i == 0u ? first_edit : last_edit;
        const size_t length = i == 0u ? sizeof(first_edit) : sizeof(last_edit);
        require(r->kind == VOS_BK_KIND_ROLLBACKABLE && r->schema_class == VOS_BK_SCHEMA_DATA_ONLY &&
                r->region_id == policy.rules[i].region_id && r->schema_id == 77u && r->schema_gen == 1u &&
                r->payload_len == length && memcmp(r->payload, expected, length) == 0, "latest edits");
    }
    require(ns->fresh_count == VOS_BK_FRESH_OTHER + 1u &&
            s->next_epoch == FIRST_EPOCH + ns->fresh_count, "fresh scopes");
    for (uint32_t i = 0u; i < ns->fresh_count; ++i) {
        const struct vos_bk_fresh_slot *f = &ns->fresh[i];
        require(f->region_id == 1000u + i && f->fresh_class == (enum vos_bk_fresh_class)i &&
                f->has_initializer && !f->enrolled && !f->reconciled &&
                f->scope_epoch == FIRST_EPOCH + i && !f->spent_count && !f->attempts_remaining &&
                vos_bk_fresh_check_token(s, f->region_id, SPENT) == VOS_BK_ERR_FRESH_DENIED &&
                vos_bk_fresh_check_token(s, f->region_id, SPENT + 1u) == VOS_BK_ERR_FRESH_DENIED &&
                vos_bk_fresh_check_attempt(s, f->region_id) == VOS_BK_ERR_FRESH_DENIED,
                "fresh authority");
    }
}

static void controls(const struct copies *latest, const struct copies *old)
{
    struct replacement device;
    personalize(&device);
    const struct vos_bk_byte_source history = {.buf = old->data[0].bytes, .length = old->data[0].length};
    struct vos_bk_consent grant = consent_for(VOS_BK_OP_RESTORE);
    require(vos_bk_restore_stream(&device.store, &grant, &policy, old->key[0], &history) == VOS_BK_OK &&
            vos_bk_active_namespace(&device.store)->generation == PREVIOUS, "historical import");
    personalize(&device);
    struct copies bad = *old;
    memcpy(bad.heads, latest->heads, sizeof(bad.heads));
    require(recover(&device, &bad, UINT32_MAX, 0) == WRONG_OBJECT, "authentic stale object");
    bad = *latest;
    bad.heads[0] = old->heads[0];
    require(recover(&device, &bad, UINT32_MAX, 0) == CONFLICT, "split heads");
    bad = *latest;
    ++bad.heads[0].commit;
    bad.heads[1] = bad.heads[0];
    require(recover(&device, &bad, UINT32_MAX, 0) == WRONG_OBJECT, "wrong head commit");
    bad = *latest;
    bad.data[0].bytes[0] ^= 1u;
    require(recover(&device, &bad, UINT32_MAX, 0) == WRONG_OBJECT, "damaged object");
    bad = *latest;
    memcpy(bad.key, old->key, sizeof(bad.key));
    require(recover(&device, &bad, UINT32_MAX, 0) == UNAUTHENTICATED, "wrong holder key");
    for (unsigned role = 0; role < 3u; ++role) {
        bad = *latest;
        if (role == 0u) {
            wipe(bad.data, sizeof(bad.data));
        } else if (role == 1u) {
            wipe(bad.key, sizeof(bad.key));
            wipe(bad.key_present, sizeof(bad.key_present));
        } else {
            wipe(bad.heads, sizeof(bad.heads));
        }
        require(recover(&device, &bad, UINT32_MAX, 0) == MISSING, "missing role");
    }
    require(pristine(&device) && device.store.write_counter == 0u, "refusal before staging");
    bad = *latest;
    require(recover(&device, &bad, UINT32_MAX, 1) == DAMAGED &&
            device.store.write_counter > 0u && !device.store.staging_valid && pristine(&device),
            "late corruption after selection");
}

static const char *missing_domain(const struct copies *survivors)
{
    const int missing[] = {
        survivors->data[0].length == 0u, survivors->data[1].length == 0u,
        !survivors->key_present[0], !survivors->key_present[1],
        !survivors->heads[0].lineage, !survivors->heads[1].lineage
    };
    const char *name = NULL;
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); ++i) {
        if (missing[i]) {
            require(name == NULL, "multiple missing domains");
            name = domains[i];
        }
    }
    require(name != NULL, "no missing domain");
    return name;
}

int main(void)
{
    struct copies previous = {0};
    struct copies latest = {0};
    export_then_destroy(&previous, &latest);
    controls(&latest, &previous);
    wipe(&previous, sizeof(previous));
    for (size_t i = 0; i < sizeof(domains) / sizeof(domains[0]); ++i) {
        struct copies survivors = latest;
        const size_t replica = i % 2u;
        if (i < 2u) {
            wipe(&survivors.data[replica], sizeof(survivors.data[replica]));
        } else if (i < 4u) {
            wipe(survivors.key[replica], sizeof(survivors.key[replica]));
            survivors.key_present[replica] = 0u;
        } else {
            wipe(&survivors.heads[replica], sizeof(survivors.heads[replica]));
        }
        struct replacement receiver;
        personalize(&receiver);
        const uint32_t chunks = (sizeof(first_edit) + policy.chunk_size - 1u) / policy.chunk_size +
                                (sizeof(last_edit) + policy.chunk_size - 1u) / policy.chunk_size;
        for (uint32_t cut = 0u; cut <= chunks; ++cut) {
            require(recover(&receiver, &survivors, cut, 0) == INTERRUPTED &&
                    pristine(&receiver) && !receiver.store.staging_valid, "interrupted staging");
        }
        require(recover(&receiver, &survivors, UINT32_MAX, 0) == RESTORED, "surviving replicas");
        verify(&receiver, &survivors.heads[survivors.heads[0].lineage == 0u]);
        printf("restored %s\n", missing_domain(&survivors));
        wipe(&survivors, sizeof(survivors));
    }
    wipe(&latest, sizeof(latest));
    return EXIT_SUCCESS;
}
