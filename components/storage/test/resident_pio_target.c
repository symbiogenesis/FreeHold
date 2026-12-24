// SPDX-License-Identifier: Apache-2.0
/* The replay driver puts the unchanged receipt verifier, typed key codec
 * and resident owner before this fixture in one target translation unit. */
#include "resident_exchange.h"

/* Finite transcript of the separate crypto image. Only the exact two
 * preimages in each authenticated version receive an answer. */
struct vos_crypto_core {
    const uint8_t *pair;
    uint32_t slot;
};

int vos_crypto_core_domain_binding(const struct vos_crypto_core *core, uint32_t slot,
                                   struct vos_crypto_domain_binding *binding)
{
    if (core == NULL || core->slot != slot || binding == NULL) return 0;
    binding->domain_id = row_domain(core->pair);
    binding->key_context = 1u;
    binding->key_epoch = 1u;
    binding->has_epoch_seal = 0u;
    binding->epoch_available = 1u;
    return 1;
}

int vos_crypto_core_keyed_digest(const struct vos_crypto_core *core, uint32_t slot,
                                 const uint8_t *bytes, size_t length, uint8_t digest[32])
{
    if (core == NULL || core->slot != slot || bytes == NULL ||
        (length != PAYLOAD_BYTES && length != RECORD_BYTES)) return 0;
    for (size_t i = 0u; i < 2u; ++i) {
        const uint8_t *row = core->pair + i * ROW_BYTES;
        const size_t offset = length == PAYLOAD_BYTES ? 0u : RECORD;
        if (equal_bytes_ct(row + offset, bytes, length)) {
            copy_bytes(digest, row + (offset == 0u ? DIGEST : ROOT), 32u);
            return 1;
        }
    }
    return 0;
}

/* Project the length and digest returned by the native successor lookup. */
int vos_storage_typed_lookup(const struct vos_storage_typed_store *store,
                             uint64_t domain, const struct vos_storage_typed_key *key,
                             struct vos_storage_extent *extent)
{
    const uint8_t *pair = store->crypto->pair;
    uint8_t encoded[VOS_STORAGE_TYPED_KEY_BYTES];
    if (domain != row_domain(pair) || store->committed_generation != 3u ||
        !equal_bytes_ct(store->medium->checkpoint.checkpoint_mac, pair + ROW_BYTES + CHECKPOINT, 32u) ||
        !vos_storage_typed_key_encode(key, encoded, sizeof(encoded))) return VOS_TREE_MISSING;
    for (size_t i = 0u; i < 2u; ++i) {
        const uint8_t *row = pair + i * ROW_BYTES;
        if (equal_bytes_ct(encoded, row + TYPED_KEY, sizeof(encoded))) {
            extent->byte_length = PAYLOAD_BYTES;
            copy_bytes(extent->content_digest, row + DIGEST, 32u);
            return VOS_TREE_FOUND;
        }
    }
    return VOS_TREE_MISSING;
}

struct service {
    struct vos_crypto_core core;
    struct vos_storage_pio_device device;
    struct vos_storage_typed_pio pio;
    struct vos_storage_typed_resident_receipt receipt[2];
    struct vos_resident_handle handle[2];
    struct vos_resident_owner owner;
    uint8_t output[PAYLOAD_BYTES];
};

_Static_assert(2u * sizeof(struct service) <= 8192u, "service grant");
_Static_assert(2u * sizeof(struct vos_storage_typed_store) <= 1048576u, "store grant");
_Static_assert(2u * sizeof(struct vos_storage_typed_medium) <= 524288u, "medium grant");

static int read_window(unsigned long start, unsigned long end, unsigned long output,
                       uint32_t slot, uint32_t opening)
{
    return start < end && end <= output && slot < 2u && opening < 2u;
}

static int delivery(struct service *s, uint32_t holder, uint64_t sequence,
                    vos_resident_verifier policy, uint32_t receipt, int accepted)
{
    const struct vos_resident_handle *h = &s->handle[holder];
    size_t length = 999u;
    s->output[0] = 0xa5u;
    const int ok = vos_resident_complete(&s->owner, h, h->identity.domain, sequence, 5u,
                                         policy, &s->receipt[receipt], s->output,
                                         sizeof(s->output), &length);
    if (accepted != ok || s->owner.pending[holder].active != (uint32_t)!accepted) return 0;
    if (!accepted) return length == 999u && s->output[0] == 0xa5u;
    return length == h->length &&
           equal_bytes_ct(s->output, s->core.pair + holder * ROW_BYTES + h->start, length);
}

static int run_pair(const uint8_t *pair, uint32_t slot, struct service *s,
                    struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    const uint64_t domain = row_domain(pair);
    const int user = slot == VOS_CRYPTO_DOMAIN_USER;
    s->core.slot = slot;
    s->core.pair = pair;
    s->pio.device = &s->device;
    s->pio.open_epoch = 1u;
    s->pio.bound_store = store;
    store->open = 1u;
    store->persistence = &s->pio;
    store->medium = medium;
    store->crypto = &s->core;
    store->crypto_slot = slot;
    store->domain_id = domain;
    store->committed_generation = 3u;
    medium->checkpoint.snapshot_count = 1u;
    medium->checkpoint.snapshots[0] = 2u;
    medium->checkpoint.commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE;
    copy_bytes(medium->checkpoint.checkpoint_mac, pair + ROW_BYTES + CHECKPOINT, 32u);

    struct vos_resident_owner *owner = &s->owner;
    if (!vos_resident_init(owner, 1u, 2u, 99u)) return 1;
    uint64_t seq[2];
    for (uint32_t i = 0u; i < 2u; ++i) {
        const uint8_t *row = pair + i * ROW_BYTES;
        struct vos_storage_typed_resident_receipt *r = &s->receipt[i];
        r->pio = &s->pio;
        r->store = store;
        r->medium = medium;
        r->crypto = &s->core;
        r->pinned = get_le32(row + RECORD + 48u);
        r->length = PAYLOAD_BYTES;
        copy_bytes(r->checkpoint_mac, row + CHECKPOINT, 32u);
        if (!vos_storage_typed_key_decode(row + TYPED_KEY, 48u, &r->key)) return 2;
        r->identity.owner = 7u;
        r->identity.domain = domain;
        r->identity.object = r->key.object;
        r->identity.version = r->key.version;
        r->identity.generation = 2u + i;
        r->identity.kind = user ? VOS_RESIDENT_USER : VOS_RESIDENT_SYSTEM;
        copy_bytes(r->identity.root, row + ROOT, 32u);
        if (i == 0u) {
            if (!vos_resident_publish(owner, &r->identity, row, r->length)) return 3;
        } else {
            if (!user) vos_resident_generation(owner, 3u);
            if (!vos_resident_replace(owner, &r->identity, row, r->length)) return 4;
        }
        if (!vos_resident_admit(owner, i, domain, &r->identity, 1u - i, r->length - (1u - i),
                                1u, 99u, &s->handle[i]) ||
            !vos_resident_begin(owner, &s->handle[i], domain, 0u, s->handle[i].length, 2u, &seq[i]))
            return 5;
    }

    s->device.requires_reset = 1u;
    if (!delivery(s, 1u, seq[1], VOS_RESIDENT_EXACT, 1u, 0)) return 6;
    s->device.requires_reset = 0u;
    ++s->pio.open_epoch;
    if (!delivery(s, 1u, seq[1], VOS_RESIDENT_EXACT, 1u, 0)) return 7;
    --s->pio.open_epoch;
    owner->common.backing[1].bytes[0] ^= 1u;
    if (!delivery(s, 1u, seq[1], VOS_RESIDENT_EXACT, 1u, 0)) return 8;
    owner->common.backing[1].bytes[0] ^= 1u;
    medium->checkpoint.snapshot_count = 0u;
    if (!delivery(s, 0u, seq[0], VOS_RESIDENT_RETAINED, 0u, 0)) return 9;
    medium->checkpoint.snapshot_count = 1u;

    const unsigned long start = cgetaddr(owner->pending);
    const unsigned long end = cgetaddr(owner) + sizeof(*owner);
    if (!read_window(start, end, cgetaddr(s->output), slot, 1u)) return 10;
    for (uint32_t round = 0u; round < 3u; ++round) {
        if (!delivery(s, 0u, seq[0], VOS_RESIDENT_EXACT, 0u, 0) ||
            !delivery(s, 1u, seq[1], VOS_RESIDENT_RETAINED, 0u, 0) ||
            !delivery(s, 0u, seq[0], VOS_RESIDENT_RETAINED, 0u, user) ||
            !delivery(s, 1u, seq[1], VOS_RESIDENT_EXACT, 1u, 1)) return 11;
        for (uint32_t i = user ? 0u : 1u; i < 2u; ++i) {
            if (!vos_resident_begin(owner, &s->handle[i], domain, 0u,
                                    s->handle[i].length, 6u, &seq[i])) return 12;
        }
    }
    if (!read_window(start, end, cgetaddr(s->output), slot, 0u)) return 13;
    if (vos_resident_retire_predecessor(owner, &s->receipt[0].identity, 0) ||
        owner->pending[0].active || !owner->common.backing[0].occupied ||
        !equal_bytes_ct(owner->common.backing[0].bytes, pair, PAYLOAD_BYTES) ||
        !delivery(s, 1u, seq[1], VOS_RESIDENT_EXACT, 1u, 1)) return 14;
    return 0;
}

int resident_exchange(const uint8_t *rows, struct service *services,
                      struct vos_storage_typed_store *stores,
                      struct vos_storage_typed_medium *media)
{
    for (uint32_t i = 0u; i < 2u; ++i) {
        const int result = run_pair(rows + i * 2u * ROW_BYTES, i, &services[i], &stores[i], &media[i]);
        if (result != 0) return (int)(32u * i) + result;
    }
    return 0;
}
