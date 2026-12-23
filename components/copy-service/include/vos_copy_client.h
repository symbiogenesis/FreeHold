// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_COPY_CLIENT_H
#define VOS_COPY_CLIENT_H

#include <stddef.h>
#include <stdint.h>

/* One exact-length transfer per session generation in the
 * [recovery campaign](../../../docs/implementation/contracts/supervisor-context.md#copy-service-recovery-across-publication).
 * The client owns this record across service faults. Initialize session and
 * nonzero generation from the current binding, with all other fields zero. */
struct vos_copy_client {
    uint32_t session, generation, request;
    size_t length;
    enum { VOS_COPY_READY, VOS_COPY_LIVE, VOS_COPY_DELIVERED, VOS_COPY_RETIRED } phase;
};

struct vos_copy_key {
    uint32_t session, generation, request;
};

enum vos_copy_retirement {
    VOS_COPY_RETIRE_REFUSED, VOS_COPY_NO_RESULT, VOS_COPY_PEER_RESTARTED
};

/* The serialized adapter reports the acquired producer publication and
 * terminal publication respectively. The reply and its bytes must remain
 * stable and disjoint from client state and the destination. Refusal leaves
 * both client state and output unchanged. */
int vos_copy_client_publish(struct vos_copy_client *client,
                            const struct vos_copy_key *key, uint32_t operation,
                            size_t length);
int vos_copy_client_deliver(struct vos_copy_client *client,
                            const struct vos_copy_key *key,
                            const uint8_t *bytes, size_t length,
                            uint8_t *destination, size_t capacity);

/* Only the trusted adapter may report a quiesced, revoked session with
 * acknowledged kernel retirement. A generation number cannot establish
 * revocation. Reopening still requires ring initialization and a new grant. */
enum vos_copy_retirement vos_copy_client_retire(struct vos_copy_client *client,
                                                uint32_t session, uint64_t next);

/* After the kernel acknowledges the fresh start, the adapter supplies
 * one stable snapshot of the initialized ring before either endpoint runs. */
int vos_copy_client_reopen(struct vos_copy_client *client,
                           uint32_t session, uint32_t generation,
                           uint32_t produced, uint32_t consumed, uint32_t armed);

#endif
