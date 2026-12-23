// SPDX-License-Identifier: Apache-2.0
#include "vos_resident_reads.h"

#ifdef VOS_STORAGE_FIXED_TYPED_PIO
#include "vos_storage_typed_pio.h"
#endif

_Static_assert(VOS_RESIDENT_BACKINGS == 2U, "one current backing and one predecessor");

#ifdef VOS_STORAGE_TARGET
extern unsigned long cgetaddr(const void *pointer);
#define PUT(o, kind, cell, value) do { (cell) = (value); } while (0)
#else
static void stored(struct vos_resident_owner *o, uint32_t kind,
                   const void *address, size_t length)
{
    if (o->observe != 0) o->observe(o->observation, kind, address, length);
}

#define PUT(o, kind, cell, value) do { \
    stored((o), (kind), &(cell), sizeof(cell)); (cell) = (value); \
} while (0)
#endif

static int overlap(const void *a, size_t alen, const void *b, size_t blen)
{
    if (alen == 0 || blen == 0) return 0;
#ifdef VOS_STORAGE_TARGET
    const unsigned long x = cgetaddr(a), y = cgetaddr(b);
#else
    const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
#endif
    return x <= y ? y - x < alen : x - y < blen;
}

static int outside_owner(const struct vos_resident_owner *o, const void *p, size_t n)
{
    return !overlap(o, sizeof(*o), p, n);
}

static uint32_t other_backing(uint32_t current)
{
    return current == 0U ? 1U : 0U;
}

static int identity_ok(const struct vos_resident_identity *i)
{
    return i != 0 && (i->kind == VOS_RESIDENT_SYSTEM || i->kind == VOS_RESIDENT_USER)
           && i->version != 0;
}

static int resident_bytes_equal(const uint8_t *a, const uint8_t *b, size_t length)
{
    uint8_t diff = 0u;
    for (size_t i = 0u; i < length; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int identity_equal(const struct vos_resident_identity *a,
                          const struct vos_resident_identity *b)
{
    return a->owner == b->owner && a->domain == b->domain &&
           a->object == b->object && a->version == b->version &&
           a->kind == b->kind && a->generation == b->generation &&
           resident_bytes_equal(a->root, b->root, sizeof(a->root));
}

static int handle_equal(const struct vos_resident_handle *a,
                        const struct vos_resident_handle *b)
{
    return a->boot == b->boot && a->token == b->token &&
           a->holder == b->holder && a->start == b->start && a->length == b->length &&
           identity_equal(&a->identity, &b->identity);
}

/* Keep the byte arrays in loops. An aggregate copy of both backings
 * expands every individual byte access in the scalar compiler. */
static void snapshot_common(struct vos_resident_common *to,
                            const struct vos_resident_common *from)
{
    to->boot = from->boot;
    to->generation = from->generation;
    to->next_token = from->next_token;
    to->last_version = from->last_version;
    to->limit = from->limit;
    to->current = from->current;
    to->grants = from->grants;
    for (uint32_t i = 0u; i < VOS_RESIDENT_BACKINGS; ++i) {
        struct vos_resident_backing *b = &to->backing[i];
        const struct vos_resident_backing *source = &from->backing[i];
        b->identity = source->identity;
        b->length = source->length;
        b->occupied = source->occupied;
        b->accepting = source->accepting;
        for (size_t j = 0u; j < VOS_RESIDENT_BYTES; ++j) b->bytes[j] = source->bytes[j];
    }
    for (uint32_t i = 0u; i < VOS_RESIDENT_HOLDERS; ++i)
        to->reservation[i] = from->reservation[i];
}

/* Compare the complete initialized state, including inactive slots and
 * unused payload bytes. Struct padding has no typed interpretation. */
static int common_equal(const struct vos_resident_common *a, const struct vos_resident_common *b)
{
    if (a->boot != b->boot || a->generation != b->generation ||
        a->next_token != b->next_token || a->last_version != b->last_version ||
        a->limit != b->limit || a->current != b->current || a->grants != b->grants)
        return 0;
    for (uint32_t i = 0u; i < VOS_RESIDENT_BACKINGS; ++i) {
        const struct vos_resident_backing *x = &a->backing[i], *y = &b->backing[i];
        if (x->length != y->length || x->occupied != y->occupied || x->accepting != y->accepting ||
            !identity_equal(&x->identity, &y->identity) ||
            !resident_bytes_equal(x->bytes, y->bytes, sizeof(x->bytes)))
            return 0;
    }
    for (uint32_t i = 0u; i < VOS_RESIDENT_HOLDERS; ++i) {
        const struct vos_resident_reservation *x = &a->reservation[i], *y = &b->reservation[i];
        if (x->expires != y->expires || x->live != y->live || x->renewed != y->renewed ||
            x->backing != y->backing || !handle_equal(&x->handle, &y->handle))
            return 0;
    }
    return 1;
}

static int authority(const struct vos_resident_owner *o,
                     const struct vos_resident_handle *h,
                     uint64_t domain, uint64_t now)
{
    const struct vos_resident_common *c = &o->common;
    if (h == 0 || h->holder >= VOS_RESIDENT_HOLDERS) return 0;
    const struct vos_resident_reservation *r = &c->reservation[h->holder];
    if (!r->live || now >= r->expires || !handle_equal(h, &r->handle)) return 0;
    const struct vos_resident_backing *b = &c->backing[r->backing];
    if (!b->occupied || !b->accepting ||
        domain != b->identity.domain || h->boot != c->boot ||
        (c->grants & (1U << h->holder)) == 0 ||
        !identity_equal(&h->identity, &b->identity) ||
        (b->identity.kind == VOS_RESIDENT_SYSTEM &&
         b->identity.generation != c->generation)) return 0;
    return 1;
}

#ifdef VOS_STORAGE_TARGET
int vos_resident_init(struct vos_resident_owner *o, uint64_t boot,
                      uint64_t generation, uint64_t limit)
#else
int vos_resident_init(struct vos_resident_owner *o, uint64_t boot,
                      uint64_t generation, uint64_t limit,
                      vos_resident_observer observe, void *observation)
#endif
{
    if (o == 0 || limit == 0 || boot > limit || generation > limit) return 0;
    /* Keep the two payloads as bounded byte loops in the scalar lowering. */
    for (uint32_t slot = 0u; slot < VOS_RESIDENT_BACKINGS; ++slot) {
        struct vos_resident_backing *b = &o->common.backing[slot];
        b->identity = (struct vos_resident_identity){0};
        for (size_t i = 0u; i < VOS_RESIDENT_BYTES; ++i) b->bytes[i] = 0u;
        b->length = 0u;
        b->occupied = 0u;
        b->accepting = 0u;
    }
    const struct vos_resident_reservation empty = {0};
    for (uint32_t holder = 0u; holder < VOS_RESIDENT_HOLDERS; ++holder) {
        o->common.reservation[holder] = empty;
        o->pending[holder] = (struct vos_resident_request){0};
        o->sequence[holder] = 0u;
    }
    o->common.next_token = 0u;
    o->common.last_version = 0u;
    o->common.current = 0u;
    o->common.boot = boot; o->common.generation = generation;
    o->common.limit = limit; o->common.grants = (1U << VOS_RESIDENT_HOLDERS) - 1U;
#ifndef VOS_STORAGE_TARGET
    o->observe = observe; o->observation = observation;
#endif
    return 1;
}

static int publish_backing(struct vos_resident_owner *o, uint32_t slot,
                           const struct vos_resident_identity *identity,
                           const uint8_t *bytes, size_t length)
{
    struct vos_resident_backing *b = &o->common.backing[slot];
    if (!identity_ok(identity) || b->occupied ||
        length > VOS_RESIDENT_BYTES || (length != 0u && bytes == NULL) ||
        !outside_owner(o, bytes, length) ||
        identity->version <= o->common.last_version ||
        identity->version > o->common.limit ||
        (identity->kind == VOS_RESIDENT_SYSTEM &&
         identity->generation != o->common.generation)) return 0;
    const struct vos_resident_identity id = *identity;
    for (size_t i = 0; i < length; ++i)
        PUT(o, VOS_RESIDENT_COMMON, b->bytes[i], bytes[i]);
    PUT(o, VOS_RESIDENT_COMMON, b->identity, id);
    PUT(o, VOS_RESIDENT_COMMON, b->length, length);
    PUT(o, VOS_RESIDENT_COMMON, b->occupied, 1U);
    PUT(o, VOS_RESIDENT_COMMON, b->accepting, 1U);
    PUT(o, VOS_RESIDENT_COMMON, o->common.last_version, id.version);
    PUT(o, VOS_RESIDENT_COMMON, o->common.current, slot);
    return 1;
}

int vos_resident_publish(struct vos_resident_owner *o,
                         const struct vos_resident_identity *identity,
                         const uint8_t *bytes, size_t length)
{
    if (o == 0 || o->common.backing[o->common.current].occupied) return 0;
    return publish_backing(o, 0, identity, bytes, length);
}

int vos_resident_replace(struct vos_resident_owner *o,
                         const struct vos_resident_identity *identity,
                         const uint8_t *bytes, size_t length)
{
    if (o == 0 || identity == 0) return 0;
    const struct vos_resident_backing *current = &o->common.backing[o->common.current];
    if (!current->occupied || !current->accepting || identity->owner != current->identity.owner ||
        identity->domain != current->identity.domain || identity->object != current->identity.object ||
        identity->kind != current->identity.kind) return 0;
    return publish_backing(o, other_backing(o->common.current), identity, bytes, length);
}

int vos_resident_admit(struct vos_resident_owner *o, uint32_t holder,
                       uint64_t domain, const struct vos_resident_identity *identity,
                       size_t start, size_t length, uint64_t now, uint64_t expires,
                       struct vos_resident_handle *output)
{
    if (o == 0 || holder >= VOS_RESIDENT_HOLDERS || output == 0 ||
        !outside_owner(o, output, sizeof(*output)) || !identity_ok(identity)) return 0;
    struct vos_resident_common *c = &o->common;
    const struct vos_resident_backing *b = &c->backing[c->current];
    if (!b->occupied || !b->accepting || c->reservation[holder].live ||
        (c->grants & (1U << holder)) == 0 || domain != b->identity.domain ||
        !identity_equal(identity, &b->identity) ||
        (identity->kind == VOS_RESIDENT_SYSTEM && identity->generation != c->generation) ||
        start > b->length || length > b->length - start ||
        expires <= now || expires > c->limit || c->next_token >= c->limit) return 0;
    struct vos_resident_handle h = {0};
    h.identity = *identity; h.boot = c->boot; h.token = c->next_token + 1;
    h.holder = holder; h.start = start; h.length = length;
    PUT(o, VOS_RESIDENT_COMMON, c->next_token, h.token);
    PUT(o, VOS_RESIDENT_COMMON, c->reservation[holder].handle, h);
    PUT(o, VOS_RESIDENT_COMMON, c->reservation[holder].expires, expires);
    PUT(o, VOS_RESIDENT_COMMON, c->reservation[holder].renewed, 0U);
    PUT(o, VOS_RESIDENT_COMMON, c->reservation[holder].backing, c->current);
    PUT(o, VOS_RESIDENT_COMMON, c->reservation[holder].live, 1U);
    PUT(o, VOS_RESIDENT_RESPONSE, *output, h);
    return 1;
}

int vos_resident_renew(struct vos_resident_owner *o,
                       const struct vos_resident_handle *h, uint64_t domain,
                       uint64_t now, uint64_t expires)
{
    if (o == 0 || !authority(o, h, domain, now)) return 0;
    struct vos_resident_reservation *r = &o->common.reservation[h->holder];
    if (r->renewed >= VOS_RESIDENT_RENEWALS || expires <= r->expires ||
        expires > o->common.limit) return 0;
    PUT(o, VOS_RESIDENT_COMMON, r->expires, expires);
    PUT(o, VOS_RESIDENT_COMMON, r->renewed, r->renewed + 1U);
    return 1;
}

int vos_resident_close(struct vos_resident_owner *o,
                       const struct vos_resident_handle *h, uint64_t domain)
{
    if (o == 0 || h == 0 || h->holder >= VOS_RESIDENT_HOLDERS) return 0;
    const uint32_t holder = h->holder;
    struct vos_resident_reservation *r = &o->common.reservation[holder];
    if (!r->live || domain != r->handle.identity.domain ||
        !handle_equal(h, &r->handle)) return 0;
    PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder].active, 0U);
    PUT(o, VOS_RESIDENT_COMMON, r->live, 0U);
    return 1;
}

int vos_resident_begin(struct vos_resident_owner *o,
                       const struct vos_resident_handle *h, uint64_t domain,
                       size_t offset, size_t length, uint64_t now,
                       uint64_t *sequence)
{
    if (o == 0 || sequence == 0 || !outside_owner(o, sequence, sizeof(*sequence)) ||
        !authority(o, h, domain, now) || offset > h->length ||
        length > h->length - offset) return 0;
    const uint32_t holder = h->holder;
    if (o->pending[holder].active || o->sequence[holder] >= o->common.limit) return 0;
    struct vos_resident_request r = {0};
    r.active = 1; r.sequence = o->sequence[holder] + 1; r.token = h->token;
    r.offset = h->start + offset; r.length = length;
    /* BEGIN_TRAFFIC: all persistent read stores are holder-private or output. */
    PUT(o, VOS_RESIDENT_PRIVATE, o->sequence[holder], r.sequence);
    PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder], r);
    PUT(o, VOS_RESIDENT_RESPONSE, *sequence, r.sequence);
    return 1;
}

int vos_resident_complete(struct vos_resident_owner *o,
                          const struct vos_resident_handle *h,
                          uint64_t domain, uint64_t sequence, uint64_t now,
                          vos_resident_verifier verify, vos_resident_verification verification,
                          uint8_t *output, size_t capacity, size_t *length)
{
    uint8_t snapshot[VOS_RESIDENT_BYTES];
    if (o == 0 || h == 0 || h->holder >= VOS_RESIDENT_HOLDERS || length == 0 ||
        !outside_owner(o, length, sizeof(*length))) return 0;
    const uint32_t holder = h->holder;
    const struct vos_resident_request r = o->pending[holder];
    if (!r.active || r.sequence != sequence || r.token != h->token ||
        !handle_equal(h, &o->common.reservation[holder].handle)) return 0;
    if (capacity < r.length || (r.length != 0u && output == NULL) ||
        !outside_owner(o, output, r.length) ||
        overlap(output, r.length, length, sizeof(*length))) return 0;
    if (!authority(o, h, domain, now) || verify == 0) return 0;
    const struct vos_resident_backing *b = &o->common.backing[o->common.reservation[holder].backing];
    const struct vos_resident_identity id = b->identity;
    const size_t resident_length = b->length;
    struct vos_resident_common before;
    snapshot_common(&before, &o->common);
    for (size_t i = 0; i < resident_length; ++i) snapshot[i] = b->bytes[i];
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    if (verify == VOS_RESIDENT_EXACT) {
        if (!vos_storage_typed_verify_resident_pio(verification, &id, snapshot, resident_length)) return 0;
    } else if (verify == VOS_RESIDENT_RETAINED) {
        if (!vos_storage_typed_verify_retained_pio(verification, &id, snapshot, resident_length)) return 0;
    } else {
        return 0;
    }
#else
    if (!verify(verification, &id, snapshot, resident_length)) return 0;
#endif
    /* The callback receives no owner alias. Recheck current state after it;
     * arbitrary external writes through opaque remain outside this observer. */
    if (!common_equal(&o->common, &before) ||
        !handle_equal(h, &o->common.reservation[holder].handle) ||
        !authority(o, h, domain, now) ||
        o->pending[holder].active != r.active ||
        o->pending[holder].sequence != r.sequence ||
        o->pending[holder].token != r.token ||
        o->pending[holder].offset != r.offset ||
        o->pending[holder].length != r.length ||
        !resident_bytes_equal(b->bytes, snapshot, resident_length)) return 0;
    for (size_t i = 0; i < r.length; ++i)
        PUT(o, VOS_RESIDENT_RESPONSE, output[i], snapshot[r.offset + i]);
    PUT(o, VOS_RESIDENT_RESPONSE, *length, r.length);
    PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder].active, 0U);
    return 1;
}

void vos_resident_grants(struct vos_resident_owner *o, uint32_t grants)
{
    if (o != 0 && grants < (1U << VOS_RESIDENT_HOLDERS))
        PUT(o, VOS_RESIDENT_COMMON, o->common.grants, grants);
}

void vos_resident_generation(struct vos_resident_owner *o, uint64_t generation)
{
    if (o != 0 && generation > o->common.generation && generation <= o->common.limit)
        PUT(o, VOS_RESIDENT_COMMON, o->common.generation, generation);
}

static void release_backing(struct vos_resident_owner *o, struct vos_resident_backing *b)
{
#ifdef VOS_STORAGE_TARGET
    (void)o;
#endif
    for (size_t i = 0; i < b->length; ++i)
        PUT(o, VOS_RESIDENT_COMMON, b->bytes[i], 0U);
    PUT(o, VOS_RESIDENT_COMMON, b->occupied, 0U);
}

int vos_resident_retire(struct vos_resident_owner *o, int barrier_completed)
{
    if (o == 0 || !o->common.backing[o->common.current].occupied) return 0;
    for (uint32_t slot = 0; slot < VOS_RESIDENT_BACKINGS; ++slot)
        PUT(o, VOS_RESIDENT_COMMON, o->common.backing[slot].accepting, 0U);
    for (uint32_t holder = 0; holder < VOS_RESIDENT_HOLDERS; ++holder) {
        PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder].active, 0U);
        PUT(o, VOS_RESIDENT_COMMON, o->common.reservation[holder].live, 0U);
    }
    if (barrier_completed != 1) return 0;
    for (uint32_t slot = 0; slot < VOS_RESIDENT_BACKINGS; ++slot)
        if (o->common.backing[slot].occupied) release_backing(o, &o->common.backing[slot]);
    return 1;
}

int vos_resident_retire_predecessor(struct vos_resident_owner *o,
                                    const struct vos_resident_identity *identity,
                                    int barrier_completed)
{
    if (o == 0 || identity == 0) return 0;
    const uint32_t slot = other_backing(o->common.current);
    struct vos_resident_backing *b = &o->common.backing[slot];
    if (!b->occupied || !identity_equal(identity, &b->identity)) return 0;
    PUT(o, VOS_RESIDENT_COMMON, b->accepting, 0U);
    for (uint32_t holder = 0; holder < VOS_RESIDENT_HOLDERS; ++holder) {
        struct vos_resident_reservation *r = &o->common.reservation[holder];
        if (!r->live || r->backing != slot) continue;
        PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder].active, 0U);
        PUT(o, VOS_RESIDENT_COMMON, r->live, 0U);
    }
    if (barrier_completed != 1) return 0;
    release_backing(o, b);
    return 1;
}

int vos_resident_crash(struct vos_resident_owner *o, uint64_t new_boot)
{
    if (o == 0 || new_boot <= o->common.boot || new_boot > o->common.limit) return 0;
    for (uint32_t slot = 0; slot < VOS_RESIDENT_BACKINGS; ++slot)
        PUT(o, VOS_RESIDENT_COMMON, o->common.backing[slot].accepting, 0U);
    PUT(o, VOS_RESIDENT_COMMON, o->common.grants, 0U);
    PUT(o, VOS_RESIDENT_COMMON, o->common.boot, new_boot);
    for (uint32_t holder = 0; holder < VOS_RESIDENT_HOLDERS; ++holder) {
        PUT(o, VOS_RESIDENT_COMMON, o->common.reservation[holder].live, 0U);
        PUT(o, VOS_RESIDENT_PRIVATE, o->pending[holder].active, 0U);
    }
    return 1;
}
