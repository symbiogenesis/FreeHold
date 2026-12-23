// SPDX-License-Identifier: Apache-2.0
/* [Saved Wi-Fi credentials](../../../docs/spec.md#r-12-044a) on the
 * [native Fresh store](../README.md#authenticated-publication-and-reopen).
 * One profile owns one network security identity. Only opaque identifiers
 * enter the fixture. Holder decisions, nonrepeating attempt handles and
 * authenticated association evidence are scripted inputs. Reopen checks
 * which binding a subsequent authorized retry could use. No radio runs. */
#include <stdio.h>

#include "vos_crypto_core.h"
#include "vos_storage_publish.h"

#define REQUIRE(test) do { if (!(test)) { fprintf(stderr, "%s\n", #test); return 1; } } while (0)

enum { PROFILE = 11, NETWORK = 17, SAVED = 31, CANDIDATE = 32, SLOT = VOS_CRYPTO_DOMAIN_USER };

struct attempt {
    uint64_t handle, profile, network, version, credential;
};

struct fixture {
    struct vos_crypto_core core;
    struct vos_storage_medium medium;
    struct vos_storage_store store;
    struct attempt pending;
};

static int publish(struct fixture *f, uint64_t credential, uint32_t cut)
{
    const struct vos_storage_tx_spec tx = {
        .op_kind = credential ? VOS_STORAGE_OP_INSERT : VOS_STORAGE_OP_DELETE,
        .commit_mode = VOS_STORAGE_COMMIT_FRESH,
        .key = NETWORK, .value = credential, .fresh_region_id = NETWORK,
        .fresh_region_version = f->medium.checkpoint.fresh_region_version + 1u
    };
    uint64_t ack = 0u;
    return vos_storage_reserve(&f->store, PROFILE, &tx) &&
           vos_storage_stage(&f->store, PROFILE) &&
           vos_storage_publish(&f->store, PROFILE, cut, &ack) &&
           ack == f->store.committed_generation;
}

static int holder_action(struct fixture *f, struct attempt request, int approved, uint32_t cut)
{
    if (!approved || request.profile != PROFILE || request.network != NETWORK ||
        request.version != f->medium.checkpoint.fresh_region_version) {
        return 0;
    }
    if (request.credential == 0u) {
        f->pending = (struct attempt){0};
        return publish(f, 0u, cut);
    }
    if (request.handle == 0u) {
        return 0;
    }
    f->pending = request;
    return 1;
}

static int finish(struct fixture *f, struct attempt evidence, int authenticated, uint32_t cut)
{
    const struct attempt pending = f->pending;
    if (!pending.handle || evidence.handle != pending.handle) {
        return 0;
    }
    f->pending = (struct attempt){0};
    return authenticated && evidence.profile == pending.profile &&
           evidence.network == pending.network && evidence.credential == pending.credential &&
           evidence.version == pending.version &&
           pending.version == f->medium.checkpoint.fresh_region_version &&
           publish(f, pending.credential, cut);
}

static int recovered(struct fixture *f, uint64_t expected, uint64_t version)
{
    f->pending = (struct attempt){0};
    if (!vos_storage_reopen(&f->medium, &f->store, &f->core, SLOT, PROFILE)) {
        return 0;
    }
    const struct vos_storage_checkpoint *cp = &f->medium.checkpoint;
    uint64_t value = 0u;
    const int status = vos_storage_lookup(&f->store, PROFILE, NETWORK, &value);
    return cp->fresh_region_version == version && f->core.rot_epoch_counter == version &&
           vos_crypto_core_verify_epoch(&f->core, SLOT, cp->sealed_epoch, NETWORK,
                                        version, cp->fresh_state_digest, cp->epoch_root) &&
           (expected ? status == VOS_TREE_FOUND && value == expected : status == VOS_TREE_MISSING);
}

static int exercise(uint32_t cut)
{
    struct fixture f = {0};
    const uint8_t test_key[32] = {1u};
    const struct vos_node_geometry geometry = {.fan = 4u, .block_bytes = 96u, .arena_nodes = 32u};
    const struct vos_tree_limits limits = {.depth_limit = 6u, .visit_limit = 32u};
    vos_crypto_core_init(&f.core, 8u);
    REQUIRE(vos_crypto_core_unlock_domain(&f.core, SLOT, PROFILE, 1u, test_key, sizeof(test_key)));
    REQUIRE(vos_storage_format(&f.medium, &f.store, &f.core, SLOT, PROFILE, 1u,
                               &geometry, &limits, 1u, 12u));
    REQUIRE(publish(&f, SAVED, VOS_STORAGE_CUT_NONE));
    REQUIRE(recovered(&f, SAVED, 1u));
    struct vos_storage_medium old = f.medium;
    struct attempt replacement = {
        .handle = 1u, .profile = PROFILE, .network = NETWORK, .version = 1u, .credential = CANDIDATE
    };
    REQUIRE(!holder_action(&f, replacement, 0, 0u));
    REQUIRE(!finish(&f, replacement, 1, 0u));

    /* Change each authenticated field independently. Failed joins and
     * repeated timeouts all lack trusted evidence. Replay late success. */
    enum { IMPOSTOR, WRONG_PROFILE, WRONG_CREDENTIAL, STALE, FAILED, TIMEOUT, RETRY_TIMEOUT };
    for (unsigned i = IMPOSTOR; i <= RETRY_TIMEOUT; ++i) {
        ++replacement.handle;
        REQUIRE(holder_action(&f, replacement, 1, 0u));
        struct attempt reply = replacement;
        if (i == IMPOSTOR) ++reply.network;
        if (i == WRONG_PROFILE) ++reply.profile;
        if (i == WRONG_CREDENTIAL) ++reply.credential;
        if (i == STALE) --reply.version;
        REQUIRE(!finish(&f, reply, i < FAILED, 0u));
        REQUIRE(!finish(&f, replacement, 1, 0u));
        REQUIRE(f.medium.nonce_record.reserved_generation == 2u);
        REQUIRE(recovered(&f, SAVED, 1u));
    }

    /* A restart discards the pending handle without touching the seal. */
    ++replacement.handle;
    REQUIRE(holder_action(&f, replacement, 1, 0u));
    REQUIRE(recovered(&f, SAVED, 1u));
    REQUIRE(!finish(&f, replacement, 1, 0u));

    ++replacement.handle;
    REQUIRE(holder_action(&f, replacement, 1, 0u));
    const struct attempt late = replacement;
    ++replacement.handle;
    REQUIRE(holder_action(&f, replacement, 1, 0u));
    REQUIRE(!finish(&f, late, 1, 0u));
    const int acknowledged = cut == VOS_STORAGE_CUT_NONE;
    const int sealed = cut != VOS_STORAGE_CUT_BEFORE_EPOCH_SEAL;
    REQUIRE(finish(&f, replacement, 1, cut) == acknowledged);
    REQUIRE(f.medium.checkpoint.fresh_region_version == 2u && !f.pending.handle);
    REQUIRE(recovered(&f, sealed ? CANDIDATE : SAVED, sealed ? 2u : 1u));
    REQUIRE(!finish(&f, replacement, 1, 0u));
    struct vos_storage_store replay = {0};
    if (sealed) {
        REQUIRE(!vos_storage_reopen(&old, &replay, &f.core, SLOT, PROFILE));
        REQUIRE(!holder_action(&f, replacement, 1, 0u));
    }

    /* Forget wins over an outstanding association even with no radio. */
    old = f.medium;
    ++replacement.handle;
    replacement.version = sealed ? 2u : 1u;
    replacement.credential = 33u;
    REQUIRE(holder_action(&f, replacement, 1, 0u));
    struct attempt forget = replacement;
    forget.credential = 0u;
    REQUIRE(!holder_action(&f, forget, 0, 0u));
    REQUIRE(f.pending.handle == replacement.handle);
    REQUIRE(holder_action(&f, forget, 1, cut) == acknowledged);
    REQUIRE(f.medium.checkpoint.fresh_region_version == forget.version + 1u && !f.pending.handle);
    REQUIRE(recovered(&f, sealed ? 0u : SAVED, sealed ? 3u : 1u));
    REQUIRE(!finish(&f, replacement, 1, 0u));
    if (sealed) {
        REQUIRE(!vos_storage_reopen(&old, &replay, &f.core, SLOT, PROFILE));
    }
    return 0;
}

int main(void)
{
    REQUIRE(exercise(VOS_STORAGE_CUT_NONE) == 0);
    REQUIRE(exercise(VOS_STORAGE_CUT_BEFORE_EPOCH_SEAL) == 0);
    REQUIRE(exercise(VOS_STORAGE_CUT_BEFORE_ACK) == 0);
    puts("wifi binding: ok");
    return 0;
}
