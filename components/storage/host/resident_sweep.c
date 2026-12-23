// SPDX-License-Identifier: Apache-2.0
#include "resident_sweep.h"

#include <string.h>

/* This finite inventory relies on explicit host tags. It cannot issue a
 * machine receipt for a physical address, including a retired grant slot. */
enum { SWEPT = VOS_RESIDENT_SCALAR_REFUSED + 1u, RELEASED };

_Static_assert(VOS_RESIDENT_HOLDERS == 2u, "two independent native readers");

static int zero_bytes(const uint8_t *bytes, size_t length)
{
    for (size_t i = 0u; i < length; ++i)
        if (bytes[i] != 0u) return 0;
    return 1;
}

static int slots_empty(const vos_cap_t *slots, size_t count)
{
    for (size_t i = 0u; i < count; ++i)
        if (slots[i].tag || slots[i].value) return 0;
    return 1;
}

static int swept_unit(const struct vos_resident_native_sweep *s, uint32_t i)
{
    const struct vos_kernel_unit *unit = &s->kernel.unit[i];
    if (unit->running || unit->pending || unit->poll_hint || unit->inflight ||
        unit->depth || !zero_bytes(unit->bytes, sizeof(unit->bytes)) ||
        !slots_empty(unit->saved, sizeof(unit->saved) / sizeof(unit->saved[0])) ||
        !slots_empty(unit->grants, VOS_SUPERVISOR_UNITS))
        return 0;
    for (uint32_t d = 0u; d < VOS_KERNEL_FRAME_DEPTH; ++d)
        if (!slots_empty(unit->frames[d], VOS_KERNEL_FRAME_SLOTS)) return 0;
    /* Derive the expected inventory from the holder records. An empty
     * kernel interval alone cannot establish that its holder was swept. */
    if (i == 0u)
        return !unit->owned_bytes && !unit->owned_length &&
               !unit->owned_caps && !unit->owned_count;
    const uint32_t h = i - 1u;
    return s->holders[h] != NULL &&
           unit->owned_bytes == (const uint8_t *)s->holders[h] &&
           unit->owned_length == sizeof(*s->holders[h]) &&
           unit->owned_caps == &s->caps[h] && unit->owned_count == 1u &&
           zero_bytes(unit->owned_bytes, unit->owned_length) &&
           slots_empty(unit->owned_caps, unit->owned_count);
}

static int swept(const struct vos_resident_native_sweep *s)
{
    const struct vos_resident_scalar_retirement *a = &s->attempt;
    const struct vos_kernel_effect_state *k = &s->kernel;
    const struct vos_resident_owner *o = a->owner;
    const uint32_t units = 1u + VOS_RESIDENT_HOLDERS;
    const uint32_t members = (1u << units) - 1u;
    if (a->kernel != k || !o || o != s->owner || s->holders[0] == s->holders[1] ||
        k->manifest.units != units ||
        units > VOS_KERNEL_EFFECT_UNITS || k->manifest.restart_members != members ||
        a->members != members || a->mask != members ||
        a->epoch == UINT64_MAX || k->epoch != a->epoch + 1u ||
        k->snapshot.number != k->epoch || k->publication_epoch != a->epoch ||
        !k->bound || k->locked || k->started || k->retirement_pending ||
        k->loans || k->devices || k->needs_replenish != members ||
        o->common.current >= VOS_RESIDENT_BACKINGS ||
        k->bitmap != &s->bitmap || (s->bitmap & k->retired_mask) != k->retired_mask ||
        (k->retired_mask & a->mask) != a->mask ||
        memcmp(&o->common, &a->closed, sizeof(a->closed)) ||
        memcmp(o->pending, a->pending, sizeof(a->pending)) ||
        memcmp(o->sequence, a->sequence, sizeof(a->sequence)))
        return 0;
    for (uint32_t i = 0u; i < units; ++i)
        if (k->snapshot.retired[i] != members || k->masks[i] != (UINT64_C(1) << i) ||
            !k->roots[i].tag || k->roots[i].value != i || !swept_unit(s, i))
            return 0;
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h)
        if (o->pending[h].active || o->common.reservation[h].live) return 0;
    for (uint32_t i = 0u; i < VOS_RESIDENT_BACKINGS; ++i) {
        const struct vos_resident_backing *b = &o->common.backing[i];
        if (!b->occupied || b->accepting || b->length > sizeof(b->bytes) ||
            !zero_bytes(b->bytes + b->length, sizeof(b->bytes) - b->length))
            return 0;
    }
    return 1;
}

int vos_resident_native_scan(struct vos_resident_native_sweep *s)
{
    if (!s || s->attempt.phase != VOS_RESIDENT_SCALAR_COMPLETE) return 0;
    s->attempt.phase = VOS_RESIDENT_SCALAR_REFUSED;
    if (!swept(s)) return 0;
    s->attempt.phase = SWEPT;
    return 1;
}

int vos_resident_native_release(struct vos_resident_native_sweep *s)
{
    if (!s || s->attempt.phase != SWEPT) return 0;
    s->attempt.phase = VOS_RESIDENT_SCALAR_REFUSED;
    /* Reject changes behind the first pass before the first backing write. */
    if (!swept(s)) return 0;
    struct vos_resident_owner *owner = s->attempt.owner;
    vos_resident_grants(owner, 0u);
    memset(&s->attempt.closed, 0, sizeof(s->attempt.closed));
    if (!vos_resident_retire(owner, 1)) return 0;
    s->attempt.phase = RELEASED;
    return 1;
}
