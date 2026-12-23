// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_RESIDENT_SWEEP_H
#define VOS_RESIDENT_SWEEP_H

#include "vos_resident_scalar.h"

/* One stopped native composition, with a handle and a capability per
 * holder. The storage owner never delegates a pointer to its backing.
 * The kernel's roots and retired bitmap bits are not recycled. */
struct vos_resident_native_sweep {
    struct vos_kernel_effect_state kernel;
    struct vos_resident_scalar_retirement attempt;
    uint64_t bitmap;
    struct vos_resident_owner *owner;
    struct vos_resident_handle *holders[VOS_RESIDENT_HOLDERS];
    vos_cap_t caps[VOS_RESIDENT_HOLDERS];
};

/* Both calls require exclusive dispatch and the original private records.
 * A stale slot or incomplete pass leaves all occupied backing charged. */
int vos_resident_native_scan(struct vos_resident_native_sweep *sweep);
int vos_resident_native_release(struct vos_resident_native_sweep *sweep);

#endif
