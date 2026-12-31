// SPDX-License-Identifier: Apache-2.0
/* The protected client builder supplies the live owner, fixed PIO verifier,
 * service layout from [the exchange](resident_pio_target.c) and selected lookup.
 * Use the authenticated successor as the only resident version. */
_Static_assert(sizeof(struct vos_resident_request) == 40u, "paired request trace stride");
_Static_assert(sizeof(((struct vos_resident_owner *)0)->sequence) == 16u, "paired sequences");

#ifdef VOS_RESIDENT_TREE
/* Exact rollbackable generation and one-leaf shape supplied by the admission
 * fixture. Neither durable copy may lower the expected generation. */
int resident_checkpoint_entry(const uint8_t *pair, uint32_t slot, struct service *s,
                              struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    const uint8_t *row = pair + ROW_BYTES;
    const uint8_t *primary = pair + 2u * ROW_BYTES;
    const uint8_t *mirror = primary + CHECKPOINT_SPAN;
    store->open = 0u;
    s->core.slot = slot;
    s->core.pair = pair;
    store->crypto = &s->core;
    store->crypto_slot = slot;
    store->medium = medium;
    store->domain_id = row_domain(row);
    store->key_epoch = 1u;
    store->committed_generation = get_le64(row + RECORD + 32u);
    medium->checkpoint.snapshot_count = 1u;
    medium->checkpoint.snapshots[0] = 2u;
    medium->checkpoint.commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE;
    const uint64_t first = candidate_slot(store, primary);
    const uint64_t second = candidate_slot(store, mirror);
    const uint64_t newest = first >= second ? first : second;
    /* Only the replacement has an admission row and a corresponding leaf grant. */
    if (newest != 3u || newest != store->committed_generation ||
        (first == second && !equal_bytes_ct(primary, mirror, CHECKPOINT_SPAN))) return 0;
    const uint8_t *selected = first == newest ? primary : mirror;
    copy_bytes(medium->checkpoint.checkpoint_mac, selected + TREE_CHECKPOINT_BYTES, VOS_CRYPTO_DIGEST_BYTES);
    copy_bytes(store->active_checkpoint_bytes, selected, TREE_CHECKPOINT_BYTES);
    store->open = 1u;
    return first == newest ? 1 : 2;
}

/* Return the selection only after rechecking the installed copy. */
int resident_checkpoint_probe(const uint8_t *pair, uint32_t slot, struct service *s,
                              struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    const int selected = resident_checkpoint_entry(pair, slot, s, store, medium);
    if (selected == 0) return store->open ? 3 : 0;
    return checked_checkpoint(store, row_domain(pair + ROW_BYTES)) ? selected : 3;
}

#ifdef VOS_RESIDENT_REDO
/* One replacement leaf. The read-only snapshot omits the home copy. */
static int committed_leaf(const struct vos_storage_typed_store *store,
                          const uint8_t *journal, const uint8_t *frame)
{
    const uint8_t *cp = store->active_checkpoint_bytes;
    const uint64_t generation = store->committed_generation;
    const size_t frame_bytes = STORAGE_FRAME_HEADER_BYTES + TREE_BLOCK_BYTES;
    if (get_le64(journal) != TYPED_DEVICE_JOURNAL_MAGIC || get_le32(journal + 8u) != 1u ||
        get_le32(journal + 12u) != 0u || get_le32(cp + 52u) != 1u) return 0;
    for (size_t i = 16u; i < VOS_STORAGE_BLKDEV_BLOCK_BYTES; ++i)
        if (journal[i] != 0u) return 0;
    if (!vos_crypto_core_verify_commit_mac(store->crypto, store->crypto_slot, frame,
                                           frame_bytes, frame + frame_bytes) ||
        get_le64(frame) != TYPED_STORAGE_FRAME_TAG || get_le64(frame + 8u) != store->domain_id ||
        get_le64(frame + 16u) != store->key_epoch || get_le64(frame + 24u) != generation ||
        get_le32(frame + 32u) != 0u || get_le32(frame + 36u) != VOS_NODE_LEAF ||
        get_le64(frame + 40u) != get_le64(cp + 40u) ||
        !equal_bytes_ct(frame + 48u, cp + TREE_CHECKPOINT_BYTES - VOS_CRYPTO_TAG_BYTES,
                        VOS_CRYPTO_TAG_BYTES) ||
        !equal_bytes_ct(frame + 64u, cp + 120u, VOS_CRYPTO_DIGEST_BYTES)) return 0;

    /* Rebuild the ordered manifest under the verify-only import. */
    uint8_t manifest[32u + 24u + VOS_CRYPTO_TAG_BYTES + VOS_CRYPTO_DIGEST_BYTES];
    put_le64(manifest, TYPED_PAYLOAD_MANIFEST_TAG);
    put_le64(manifest + 8u, store->domain_id);
    put_le64(manifest + 16u, generation);
    put_le32(manifest + 24u, 1u);
    put_le32(manifest + 28u, 0u);
    copy_bytes(manifest + 32u, frame + 32u, 16u);
    put_le64(manifest + 48u, generation);
    copy_bytes(manifest + 56u, frame + 48u, VOS_CRYPTO_TAG_BYTES + VOS_CRYPTO_DIGEST_BYTES);
    return vos_crypto_core_verify_commit_mac(store->crypto, store->crypto_slot,
                                             manifest, sizeof(manifest), cp + 184u);
}

struct redo_workspace {
    uint8_t output[PAYLOAD_BYTES];
    struct service client;
};
_Static_assert(sizeof(struct redo_workspace) <= 8192u, "redo service grant");

int resident_redo_probe(const uint8_t *pair, uint32_t slot, struct redo_workspace *workspace,
                        struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    struct service *s = &workspace->client;
    const uint8_t *journal = pair + 2u * ROW_BYTES + 2u * CHECKPOINT_SPAN;
    const uint8_t *frame = journal + VOS_STORAGE_BLKDEV_BLOCK_BYTES;
    const uint8_t *extent = frame + 4u * VOS_STORAGE_BLKDEV_BLOCK_BYTES;
    struct vos_storage_typed_key key;
    size_t length = 0u;
    if (resident_checkpoint_entry(pair, slot, s, store, medium) != 1 ||
        !committed_leaf(store, journal, frame) ||
        !open_root(store, store->domain_id, frame + STORAGE_FRAME_HEADER_BYTES) ||
        !vos_storage_typed_key_decode(pair + ROW_BYTES + TYPED_KEY, 48u, &key) ||
        !vos_storage_typed_read_extent(store, store->domain_id, &key, extent, PAYLOAD_BYTES,
                                       workspace->output, PAYLOAD_BYTES, &length)) {
        store->open = 0u;
        return 0;
    }
    return (int)length;
}
#endif

/* A separate owner holds an outstanding read across publication. Keep the
 * paired owner's closed backing undisturbed until the switcher reclaims it. */
static int predecessor(struct service *s, const uint8_t *pair, const uint8_t *payload, int user)
{
    struct vos_resident_owner previous;
    struct vos_resident_handle handle;
    uint64_t sequence;
    struct vos_storage_typed_resident_receipt *old = &s->receipt[0];
    const struct vos_resident_identity *next = &s->receipt[1].identity;
    *old = s->receipt[1];
    old->pinned = get_le32(pair + RECORD + 48u);
    copy_bytes(old->checkpoint_mac, pair + CHECKPOINT, 32u);
    if (!vos_storage_typed_key_decode(pair + TYPED_KEY, 48u, &old->key)) return 0;
    old->identity.version = old->key.version;
    old->identity.generation = 2u;
    copy_bytes(old->identity.root, pair + ROOT, 32u);
    if (!vos_resident_init(&previous, 1u, 2u, 99u) ||
        !vos_resident_publish(&previous, &old->identity, pair, PAYLOAD_BYTES) ||
        !vos_resident_admit(&previous, 0u, next->domain, &old->identity, 1u, PAYLOAD_BYTES - 1u,
                            1u, 10u, &handle) ||
        !vos_resident_begin(&previous, &handle, next->domain, 0u, handle.length, 2u, &sequence)) return 0;
    if (!user) vos_resident_generation(&previous, 3u);
    if (!vos_resident_replace(&previous, next, payload, PAYLOAD_BYTES)) return 0;
    /* Both requests cover the same suffix and have the same sequence.
     * Only the new holder may use the successor receipt. */
    struct vos_resident_handle fresh;
    uint64_t fresh_sequence;
    if (!vos_resident_admit(&previous, 1u, next->domain, next, handle.start, handle.length, 3u, 10u, &fresh) ||
        !vos_resident_begin(&previous, &fresh, next->domain, 0u, fresh.length, 3u, &fresh_sequence) ||
        fresh_sequence != sequence || handle.token == fresh.token ||
        equal_bytes_ct(pair + 1u, payload + 1u, fresh.length)) return 0;
    size_t length = 999u;
    s->output[0] = 0xa5u;
    if (vos_resident_complete(&previous, &handle, next->domain, sequence, 3u,
                              VOS_RESIDENT_EXACT, old, s->output, sizeof(s->output), &length) ||
        length != 999u || s->output[0] != 0xa5u || !previous.pending[0].active) return 0;
    const struct vos_storage_typed_resident_receipt *current = &s->receipt[1];
    if (vos_resident_complete(&previous, &fresh, next->domain ^ 1u, fresh_sequence, 4u,
                              VOS_RESIDENT_EXACT, current, s->output, sizeof(s->output), &length) ||
        vos_resident_complete(&previous, &fresh, next->domain, fresh_sequence, 4u,
                              VOS_RESIDENT_EXACT, old, s->output, sizeof(s->output), &length) ||
        vos_resident_complete(&previous, &handle, next->domain, sequence, 4u,
                              VOS_RESIDENT_RETAINED, current, s->output, sizeof(s->output), &length)) return 0;
    vos_resident_grants(&previous, 2u);
    if (vos_resident_complete(&previous, &handle, next->domain, sequence, 4u,
                              VOS_RESIDENT_RETAINED, old, s->output, sizeof(s->output), &length) ||
        length != 999u || s->output[0] != 0xa5u ||
        !previous.pending[0].active || !previous.pending[1].active) return 0;
    if (!vos_resident_complete(&previous, &fresh, next->domain, fresh_sequence, 4u,
                               VOS_RESIDENT_EXACT, current, s->output, sizeof(s->output), &length) ||
        length != fresh.length || !equal_bytes_ct(s->output, payload + 1u, length) ||
        !previous.pending[0].active || previous.pending[1].active) return 0;
    vos_resident_grants(&previous, 3u);
    length = 999u;
    s->output[0] = 0xa5u;
    const int accepted = vos_resident_complete(&previous, &handle, next->domain, sequence, 5u,
                                               VOS_RESIDENT_RETAINED, old, s->output,
                                               sizeof(s->output), &length);
    if (accepted != user || previous.pending[0].active != (uint32_t)!user) return 0;
    if (user) {
        if (length != handle.length || !equal_bytes_ct(s->output, pair + 1u, length)) return 0;
    } else if (length != 999u || s->output[0] != 0xa5u) return 0;
    return !vos_resident_retire_predecessor(&previous, &old->identity, 0) &&
           !previous.pending[0].active && previous.common.backing[0].occupied &&
           equal_bytes_ct(previous.common.backing[0].bytes, pair, PAYLOAD_BYTES);
}
#endif

static int receive(struct service *s, const uint8_t *payload, const struct vos_resident_handle *h,
                   uint64_t sequence, uint64_t now, size_t offset, size_t count, int expected)
{
    size_t copied = 999u;
    s->output[0] = 0xa5u;
    const int ok = vos_resident_complete(&s->owner, h, h->identity.domain, sequence, now,
                                         VOS_RESIDENT_EXACT, &s->receipt[1], s->output,
                                         sizeof(s->output), &copied);
    if (ok != expected) return 0;
    if (!ok) return copied == 999u && s->output[0] == 0xa5u;
    return copied == count && !s->owner.pending[h->holder].active &&
           equal_bytes_ct(s->output, payload + h->start + offset, count);
}

static int run_pair(const uint8_t *pair, uint32_t slot, struct service *s,
                    struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    const uint8_t *row = pair + ROW_BYTES;
    const uint64_t domain = row_domain(row);
#ifndef VOS_RESIDENT_TREE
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
    const uint8_t *mac = row + CHECKPOINT;
    copy_bytes(medium->checkpoint.checkpoint_mac, mac, 32u);
#else
    s->pio.device = &s->device;
    s->pio.open_epoch = 1u;
    s->pio.bound_store = store;
    store->persistence = &s->pio;
    if (!resident_checkpoint_entry(pair, slot, s, store, medium)) return 25;
    const uint8_t *mac = medium->checkpoint.checkpoint_mac;
    const uint8_t *encrypted = pair + 2u * ROW_BYTES + 2u * CHECKPOINT_SPAN;
    const uint8_t *cipher = encrypted + 3u * VOS_STORAGE_BLKDEV_BLOCK_BYTES;
    uint8_t *block = store->plain_arena + 2u * TREE_BLOCK_BYTES;
    uint8_t changed[TREE_BLOCK_BYTES];
    copy_bytes(changed, encrypted, sizeof(changed));
    changed[0] ^= 1u;
    for (size_t i = 0u; i < TREE_BLOCK_BYTES; ++i) block[i] = 0xa5u;
    if (open_root(store, domain, changed)) return 22;
    for (size_t i = 0u; i < TREE_BLOCK_BYTES; ++i)
        if (block[i] != 0u) return 23;
    if (!open_root(store, domain, encrypted)) return 24;
#endif

    struct vos_storage_typed_resident_receipt *r = &s->receipt[1];
    r->pio = &s->pio;
    r->store = store;
    r->medium = medium;
    r->crypto = &s->core;
    r->length = PAYLOAD_BYTES;
    copy_bytes(r->checkpoint_mac, mac, 32u);
    if (!vos_storage_typed_key_decode(row + TYPED_KEY, 48u, &r->key)) return 1;
    r->identity.owner = 7u;
    r->identity.domain = domain;
    r->identity.object = r->key.object;
    r->identity.version = r->key.version;
    r->identity.generation = store->committed_generation;
    r->identity.kind = slot == VOS_CRYPTO_DOMAIN_USER ? VOS_RESIDENT_USER : VOS_RESIDENT_SYSTEM;
    struct vos_resident_owner *owner = &s->owner;
    const uint8_t *payload = row;
#ifdef VOS_RESIDENT_TREE
    uint8_t opened[PAYLOAD_BYTES];
    uint8_t damaged[PAYLOAD_BYTES];
    copy_bytes(damaged, cipher, PAYLOAD_BYTES);
    damaged[0] ^= 1u;
    for (size_t i = 0u; i < sizeof(opened); ++i) opened[i] = 0xa5u;
    size_t length = 999u;
    if (vos_storage_typed_read_extent(store, domain, &r->key, damaged, sizeof(damaged),
                                      opened, sizeof(opened), &length) || length != 999u) return 19;
    for (size_t i = 0u; i < sizeof(opened); ++i)
        if (opened[i] != 0xa5u) return 20;
    if (!vos_storage_typed_read_extent(store, domain, &r->key, cipher, PAYLOAD_BYTES,
                                       opened, sizeof(opened), &length) ||
        length != PAYLOAD_BYTES) return 21;
    payload = opened;
    /* Construct the admission from the authenticated volume. The client
     * receives neither the successor's payload digest nor its resident root. */
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    r->pinned = resident_pinned(store, store->committed_generation);
    if (!vos_storage_typed_object_digest(store, payload, length, digest) ||
        !resident_root(r, digest, r->identity.root)) return 26;
#else
    r->pinned = get_le32(row + RECORD + 48u);
    copy_bytes(r->identity.root, row + ROOT, 32u);
#endif
    if (!vos_resident_init(owner, 1u, store->committed_generation, 99u) ||
        !vos_resident_publish(owner, &r->identity, payload, r->length)) return 2;
    for (uint32_t i = 0u; i < 2u; ++i) {
        if (!vos_resident_admit(owner, i, domain, &r->identity, i, r->length - i,
                                1u, 10u, &s->handle[i])) return 3;
    }
    if (s->handle[0].token == s->handle[1].token) return 4;

    const unsigned long start = cgetaddr(owner->pending);
    const unsigned long end = cgetaddr(owner) + sizeof(*owner);
    if (!read_window(start, end, cgetaddr(s->output), slot, 1u)) return 5;
    uint64_t seq[2];
    for (uint32_t round = 0u; round < 3u; ++round) {
        for (uint32_t i = 0u; i < 2u; ++i) {
            const struct vos_resident_handle *h = &s->handle[i];
            const size_t count = round == 0u ? h->length : 2u - round;
            if (!vos_resident_begin(owner, h, domain, h->length - count, count, 2u + round,
                                    &seq[i]) || seq[i] != round + 1u) return 6;
        }
        for (uint32_t j = 0u; j < 2u; ++j) {
            const uint32_t i = 1u - j;
            const struct vos_resident_handle *h = &s->handle[i];
            const size_t count = round == 0u ? h->length : 2u - round;
            if (!receive(s, payload, h, seq[i], 2u + round, h->length - count, count, 1)) return 7;
        }
    }
    if (!read_window(start, end, cgetaddr(s->output), slot, 0u)) return 8;

    /* Both readers have pending transfers at the authority and lifetime cuts. */
    for (uint32_t i = 0u; i < 2u; ++i) {
        if (!vos_resident_begin(owner, &s->handle[i], domain, 0u, 1u, 5u, &seq[i])) return 9;
    }
    const struct vos_resident_handle *peer = &s->handle[1];
    const struct vos_resident_handle old = s->handle[0];
    vos_resident_grants(owner, 2u);
    if (!receive(s, payload, &old, seq[0], 6u, 0u, 1u, 0) ||
        vos_resident_renew(owner, &old, domain, 6u, 15u) ||
        !vos_resident_renew(owner, peer, domain, 6u, 15u) ||
        vos_resident_renew(owner, peer, domain, 6u, 16u)) return 10;
    if (!vos_resident_close(owner, &old, domain) || owner->pending[0].active ||
        !owner->pending[1].active) return 11;
    vos_resident_grants(owner, 3u);
    if (!vos_resident_admit(owner, 0u, domain, &r->identity, 0u, r->length,
                            7u, 16u, &s->handle[0]) || s->handle[0].token <= old.token ||
        !vos_resident_begin(owner, &s->handle[0], domain, 0u, 1u, 8u, &seq[0]) ||
        seq[0] != 5u || vos_resident_close(owner, &old, domain) ||
        !receive(s, payload, &old, seq[0], 8u, 0u, 1u, 0)) return 12;
    owner->common.backing[0].bytes[0] ^= 1u;
    if (!receive(s, payload, peer, seq[1], 10u, 0u, 1u, 0)) return 13;
    owner->common.backing[0].bytes[0] ^= 1u;
#ifdef VOS_RESIDENT_TREE
    /* Neither change affects the requested key or its returned bytes.
     * The first changes a manifest digest, the second its neighbor's tag. */
    store->active_checkpoint_bytes[184] ^= 1u;
    if (!receive(s, payload, peer, seq[1], 10u, 0u, 1u, 0)) return 16;
    store->active_checkpoint_bytes[184] ^= 1u;
    block[VOS_NODE_HEADER_BYTES + VOS_STORAGE_TYPED_KEY_BYTES + 48u] ^= 1u;
    if (!receive(s, payload, peer, seq[1], 10u, 0u, 1u, 0)) return 17;
    block[VOS_NODE_HEADER_BYTES + VOS_STORAGE_TYPED_KEY_BYTES + 48u] ^= 1u;
#endif
    if (!receive(s, payload, peer, seq[1], 11u, 0u, 1u, 1) ||
        !vos_resident_begin(owner, peer, domain, 0u, 0u, 12u, &seq[1]) ||
        !receive(s, payload, peer, seq[1], 15u, 0u, 0u, 0)) return 14;
    if (!vos_resident_crash(owner, 2u) || owner->pending[0].active || owner->pending[1].active ||
        !receive(s, payload, &s->handle[0], seq[0], 15u, 0u, 1u, 0) ||
        vos_resident_retire(owner, 0) || !owner->common.backing[0].occupied ||
        !equal_bytes_ct(owner->common.backing[0].bytes, payload, PAYLOAD_BYTES)) return 15;
#ifdef VOS_RESIDENT_TREE
    if (!predecessor(s, pair, payload, slot == VOS_CRYPTO_DOMAIN_USER)) return 18;
#endif
    return 0;
}
