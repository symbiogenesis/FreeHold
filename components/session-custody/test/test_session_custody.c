// SPDX-License-Identifier: Apache-2.0
#include "vos_session_custody.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static void fill_bytes(uint8_t *dst, size_t len, uint8_t seed)
{
    for (size_t i = 0u; i < len; ++i) {
        dst[i] = (uint8_t)(seed + (uint8_t)i);
    }
}

static struct vos_sc_tls_registration make_reg(uint64_t unit_id,
                                               const char *principal,
                                               const char *origin,
                                               const uint8_t cfg_digest[VOS_SC_DIGEST_BYTES],
                                               uint8_t traffic_seed)
{
    struct vos_sc_tls_registration reg;
    memset(&reg, 0, sizeof(reg));
    reg.unit_id = unit_id;
    reg.principal_len = (uint32_t)strlen(principal);
    memcpy(reg.principal, principal, reg.principal_len);
    reg.origin_len = (uint32_t)strlen(origin);
    memcpy(reg.origin, origin, reg.origin_len);
    memcpy(reg.config_digest, cfg_digest, VOS_SC_DIGEST_BYTES);
    fill_bytes(reg.traffic_key, VOS_SC_KEY_BYTES, traffic_seed);
    reg.handshake_complete = 1u;
    reg.server_authenticated = 1u;
    reg.early_data = 0u;
    reg.resumed = 0u;
    return reg;
}

static struct vos_atls_credential make_cred(uint64_t unit_id,
                                            const char *principal,
                                            const char *origin,
                                            uint32_t scope_mask,
                                            uint32_t use_ceiling,
                                            uint64_t expiry,
                                            uint32_t account_id)
{
    struct vos_atls_credential cred;
    memset(&cred, 0, sizeof(cred));
    cred.sealed = 1u;
    cred.unit_id = unit_id;
    cred.role_len = VOS_ATLS_ROLE_BYTES;
    memcpy(cred.role, VOS_ATLS_ROLE_STR, cred.role_len);
    cred.principal_len = (uint32_t)strlen(principal);
    memcpy(cred.principal, principal, cred.principal_len);
    cred.origin_len = (uint32_t)strlen(origin);
    memcpy(cred.origin, origin, cred.origin_len);
    cred.scope_mask = scope_mask;
    cred.operation_mask = (1u << VOS_ATLS_OP_ATTEST_LOCAL_SESSION);
    cred.domain_len = VOS_ATLS_DOMAIN_BYTES;
    memcpy(cred.domain, VOS_ATLS_DOMAIN_STR, cred.domain_len);
    cred.use_ceiling = use_ceiling;
    cred.expiry = expiry;
    cred.account_id = account_id;
    return cred;
}

static struct vos_atls_client_request make_req(const char *principal,
                                               uint8_t scope,
                                               const uint8_t *payload,
                                               uint32_t payload_len)
{
    struct vos_atls_client_request req;
    memset(&req, 0, sizeof(req));
    req.role_len = VOS_ATLS_ROLE_BYTES;
    memcpy(req.role, VOS_ATLS_ROLE_STR, req.role_len);
    req.principal_len = (uint32_t)strlen(principal);
    memcpy(req.principal, principal, req.principal_len);
    req.scope = scope;
    req.operation = VOS_ATLS_OP_ATTEST_LOCAL_SESSION;
    req.domain_len = VOS_ATLS_DOMAIN_BYTES;
    memcpy(req.domain, VOS_ATLS_DOMAIN_STR, req.domain_len);
    req.request_len = payload_len;
    if (payload_len > 0u && payload != NULL) {
        memcpy(req.request_bytes, payload, payload_len);
    }
    return req;
}

static struct vos_atls_cred_policy make_cred_policy(void)
{
    struct vos_atls_cred_policy cp;
    memset(&cp, 0, sizeof(cp));
    cp.request_limit = 64u;
    cp.allowed_operation_mask = (1u << VOS_ATLS_OP_ATTEST_LOCAL_SESSION);
    cp.needs_approval = 0u;
    return cp;
}

static struct vos_atls_appraisal_policy make_policy(const char *principal,
                                                    uint64_t approved_gen,
                                                    uint8_t unit_policy,
                                                    const char *expected_alias)
{
    struct vos_atls_appraisal_policy pol;
    memset(&pol, 0, sizeof(pol));
    pol.approved_gen_count = 1u;
    pol.approved_generations[0] = approved_gen;
    pol.required_principal_len = (uint32_t)strlen(principal);
    memcpy(pol.required_principal, principal, pol.required_principal_len);
    pol.unit_policy = unit_policy;
    if (unit_policy != 0u && expected_alias != NULL) {
        pol.expected_alias_len = (uint32_t)strlen(expected_alias);
        memcpy(pol.expected_alias, expected_alias, pol.expected_alias_len);
    }
    return pol;
}

static int test_local_delivery(const struct vos_sc_vault *opened,
                               const struct vos_sc_session *approved,
                               const struct vos_sc_context_handle *peer,
                               const struct vos_atls_profile *profile,
                               const struct vos_atls_fetch_request *request,
                               const uint8_t *wire, size_t wire_len,
                               const uint8_t *object, uint32_t length)
{
    const struct vos_sc_context_handle handle = approved->bound_handle;
    const struct vos_sc_destination grant = {
        .context = handle,
        .recipient = 29u, .grant_epoch = 3u, .expires = 8u, .request = *request, .live = 1u,
        .bytes = {0xa5u}
    };
    struct vos_sc_destination stale = grant;
    stale.context.handle_mac[0] ^= 1u;
    struct vos_sc_vault fresh = *opened;
    struct vos_sc_session reopened = *approved;
    CHECK(vos_sc_stage_delivery(&reopened, &fresh, profile, 3u, &stale, wire, wire_len,
                                object, length) == VOS_SC_ERR_CREDENTIAL_AUTH,
          "prior grant on fresh channel");
    for (unsigned i = 0u; i < 5u; ++i) {
        struct vos_sc_vault vault = *opened;
        struct vos_sc_session session = *approved;
        struct vos_sc_destination destination = grant;
        switch (i) {
        case 0u: destination.request.manifest_ref[0] ^= 1u; break;
        case 1u: destination.context = *peer; break;
        case 2u: session.bound_handle = *peer; break;
        case 3u: session.conn.ctx.exporter[0] ^= 1u; break;
        default: session.conn.ctx.origin[0] ^= 1u; break;
        }
        const enum vos_sc_status status = vos_sc_stage_delivery(
            &session, &vault, profile, 3u, &destination, wire, wire_len, object, length);
        CHECK(status == (i < 2u ? VOS_SC_ERR_CREDENTIAL_AUTH : VOS_SC_ERR_KEY_CUSTODY) &&
              !destination.delivered, "stage refuses grant or context substitution");
    }
    enum cut {
        GOOD, CANCELED, REPLACED, REBOUND, DIFFERENT_SLOT, DIFFERENT_OBJECT, NEW_MANIFEST,
        TAMPERED, VALID_SUBSTITUTE, DIFFERENT_ID, EXPIRES, SESSION_END, EARLY_EXPOSURE,
        EXPOSED, CLOSED, NEW_EPOCH, NEW_GENERATION, RECONNECTED, OCCUPIED, LIMIT
    };
    for (enum cut cut = GOOD; cut < LIMIT; ++cut) {
        struct vos_sc_vault vault = *opened;
        struct vos_sc_session session = *approved;
        struct vos_sc_destination destination = grant;
        if (cut == SESSION_END) {
            destination.expires = session.conn.pending_deadline + 1u;
        }
        if (cut == EARLY_EXPOSURE) {
            CHECK(vos_sc_mark_key_exposed(&vault, &handle) == VOS_SC_OK, "exposure after appraisal");
            CHECK(vos_sc_stage_delivery(&session, &vault, profile, 3u, &destination, wire, wire_len,
                                        object, length) == VOS_SC_ERR_KEY_CUSTODY, "exposed before stage");
            continue;
        }
        CHECK(vos_sc_stage_delivery(&session, &vault, profile, 3u, &destination, wire, wire_len,
                                    object, length) == VOS_SC_OK, "stage appraised object");
        struct vos_sc_pending *pending = &vault.contexts[handle.slot].pending;
        CHECK(pending->reply_len > 0u && !destination.delivered && destination.bytes[0] == 0xa5u,
              "no effect before authorized delivery");
        struct vos_sc_session clone = *approved;
        CHECK(vos_sc_stage_delivery(&clone, &vault, profile, 3u, &destination, wire, wire_len,
                                    object, length) == VOS_SC_ERR_SPENT_CONTEXT, "clone cannot restage");
        CHECK(vos_sc_deliver(&vault, peer, 4u, &destination) == VOS_SC_ERR_SPENT_CONTEXT,
              "another live context cannot complete the transfer");
        struct vos_sc_destination other = destination;
        struct vos_sc_destination *selected = &destination;
        uint64_t now = 4u;
        switch (cut) {
        case GOOD: break;
        case CANCELED: destination.live = 0u; break;
        case REPLACED: ++destination.grant_epoch; break;
        case REBOUND: ++destination.recipient; break;
        case DIFFERENT_SLOT: selected = &other; break;
        case DIFFERENT_OBJECT: destination.request.object_id[0] ^= 1u; break;
        case NEW_MANIFEST: destination.request.manifest_ref[0] ^= 1u; break;
        case TAMPERED: pending->reply[pending->reply_len - 1u] ^= 1u; break;
        case VALID_SUBSTITUTE:
        case DIFFERENT_ID: {
            struct vos_atls_fetch_reply reply = {0};
            CHECK(vos_atls_decode_fetch_reply(profile, pending->reply, pending->reply_len, &reply) ==
                  VOS_ATLS_OK, "decode staged response");
            if (cut == VALID_SUBSTITUTE) {
                reply.object_bytes[0] ^= 1u;
                CHECK(vos_sha256(reply.object_bytes, reply.object_len, reply.object_sha256) == 1,
                      "rehash changed payload");
            } else {
                reply.object_id[0] ^= 1u;
            }
            CHECK(vos_atls_encode_fetch_reply(profile, &reply, pending->reply, sizeof(pending->reply),
                                              &pending->reply_len) == VOS_ATLS_OK, "encode substitute");
            break;
        }
        case EXPIRES: now = destination.expires; break;
        case SESSION_END: now = session.conn.pending_deadline; break;
        case EXPOSED:
            CHECK(vos_sc_mark_key_exposed(&vault, &handle) == VOS_SC_OK, "expose pending");
            break;
        case CLOSED: vos_sc_session_close(&session, &vault); break;
        case NEW_EPOCH:
            CHECK(vos_sc_advance_lifecycle(&vault) == VOS_SC_OK, "advance during delivery");
            break;
        case NEW_GENERATION:
            CHECK(vos_sc_set_measurement(&vault, session.conn.ctx.unit_id, 8u) == VOS_SC_OK,
                  "change measured generation");
            break;
        case RECONNECTED:
            CHECK(vos_sc_session_reconnect(&session, &vault, peer, vault.expected_config_digest) ==
                  VOS_SC_OK, "reconnect during delivery");
            break;
        case OCCUPIED: destination.delivered = 1u; break;
        default: return 1;
        }
        uint8_t before[sizeof(*selected)];
        memcpy(before, selected, sizeof(before));
        const enum vos_sc_status result = vos_sc_deliver(&vault, &handle, now, selected);
        if (cut == GOOD) {
            CHECK(result == VOS_SC_OK && destination.delivered == 1u &&
                  destination.length == length && memcmp(destination.bytes, object, length) == 0,
                  "publish exact authorized bytes");
        } else {
            CHECK(result != VOS_SC_OK && memcmp(before, selected, sizeof(before)) == 0,
                  "refused delivery must preserve destination");
        }
        const uint8_t empty[sizeof(*pending)] = {0};
        CHECK(memcmp(pending, empty, sizeof(empty)) == 0, "erase consumed or canceled response");
        destination = grant;
        CHECK(vos_sc_deliver(&vault, &handle, 5u, &destination) != VOS_SC_OK &&
              !destination.delivered, "no replay after success or refusal");
    }
    struct vos_sc_destination early = grant;
    fresh = *opened;
    reopened = *approved;
    CHECK(vos_sc_deliver(&fresh, &handle, 3u, &early) == VOS_SC_ERR_SPENT_CONTEXT &&
          vos_sc_stage_delivery(&reopened, &fresh, profile, 3u, &early, wire, wire_len,
                                object, length) == VOS_SC_ERR_SPENT_CONTEXT && !early.delivered,
          "premature delivery consumes approval");
    return 0;
}

/* [Order comparison](../../../docs/implementation/attested-tls-protocol.md#local-delivery-checkpoint).
 * Each trace starts after the same real appraisal. Only the caller's
 * session can be copied during a trace. */
static int delivery_traces(const struct vos_sc_vault *opened,
                           const struct vos_sc_session *approved,
                           const struct vos_atls_profile *profile)
{
    const uint8_t object[] = {5u, 6u};
    struct vos_atls_fetch_request request = {
        .object_id_len = 1u, .object_id = {4u}, .manifest_ref_len = 1u, .manifest_ref = {5u}
    };
    CHECK(vos_sha256(object, sizeof(object), request.expected_digest) == 1, "trace digest");
    uint8_t wire[2][VOS_ATLS_MAX_FETCH_REQ_WIRE_BYTES];
    size_t sizes[2] = {0};
    for (unsigned i = 0u; i < 2u; ++i) {
        struct vos_atls_fetch_request encoded = request;
        encoded.manifest_ref[0] = (uint8_t)(5u + i);
        CHECK(vos_atls_encode_fetch_request(profile, &encoded, wire[i], sizeof(wire[i]), &sizes[i])
              == VOS_ATLS_OK, "trace request");
    }
    enum { RADIX = 6, TRACES = RADIX * RADIX * RADIX * RADIX };
    for (unsigned index = 0u; index < TRACES; ++index) {
        struct vos_sc_vault vault = *opened;
        struct vos_sc_destination dest = {
            .context = approved->bound_handle, .recipient = 3u, .grant_epoch = 2u,
            .expires = 7u, .request = request, .live = 1u
        };
        unsigned commands = index;
        unsigned mask = 0u;
        uint64_t now = 3u;
        for (unsigned j = 0u; j < 4u; ++j) {
            const unsigned command = commands % RADIX;
            commands /= RADIX;
            struct vos_sc_session caller = *approved;
            if (command < 2u) {
                (void)vos_sc_stage_delivery(&caller, &vault, profile, now, &dest,
                                            wire[command], sizes[command], object, sizeof(object));
            } else if (command == 5u) {
                vos_sc_session_close(&caller, &vault);
            } else {
                if (command == 3u) {
                    dest.grant_epoch = 3u;
                }
                if (command == 4u) {
                    now = dest.expires;
                } else if (now < 4u) {
                    now = 4u;
                }
                uint8_t before[sizeof(dest)];
                memcpy(before, &dest, sizeof(before));
                if (vos_sc_deliver(&vault, &approved->bound_handle, now, &dest) == VOS_SC_OK) {
                    CHECK(dest.delivered && dest.length == sizeof(object) &&
                          memcmp(dest.bytes, object, sizeof(object)) == 0, "trace publication");
                    mask |= 1u << j;
                } else {
                    CHECK(memcmp(before, &dest, sizeof(dest)) == 0, "trace refusal");
                }
            }
        }
        printf("%u %u\n", index, mask);
    }
    return 0;
}

static int test_end_to_end_software_and_unit_flows(int traces)
{
    uint8_t hmac_key[VOS_SC_KEY_BYTES];
    uint8_t custody_key[VOS_SC_KEY_BYTES];
    uint8_t cfg_digest[VOS_SC_DIGEST_BYTES];
    fill_bytes(hmac_key, sizeof(hmac_key), 0x10u);
    fill_bytes(custody_key, sizeof(custody_key), 0x40u);
    fill_bytes(cfg_digest, sizeof(cfg_digest), 0x80u);

    struct vos_sc_vault vault;
    CHECK(vos_sc_vault_init(&vault, hmac_key, custody_key, cfg_digest, 1u) == VOS_SC_OK,
          "vault init");
    CHECK(vos_sc_set_measurement(&vault, 1u, 7u) == VOS_SC_OK, "meas unit 1");
    CHECK(vos_sc_set_measurement(&vault, 2u, 7u) == VOS_SC_OK, "meas unit 2");
    CHECK(vos_sc_set_alias(&vault, (const uint8_t *)"service.example", 15u,
                           1u, (const uint8_t *)"enroll-A", 8u) == VOS_SC_OK,
          "alias A");
    CHECK(vos_sc_set_alias(&vault, (const uint8_t *)"service.example", 15u,
                           2u, (const uint8_t *)"enroll-B", 8u) == VOS_SC_OK,
          "alias B");

    /* Cross-unit alias collision on same origin MUST be rejected. */
    CHECK(vos_sc_set_alias(&vault, (const uint8_t *)"service.example", 15u,
                           2u, (const uint8_t *)"enroll-A", 8u) == VOS_SC_ERR_HANDLE_AUTH,
          "cross-unit alias collision rejected");

    const struct vos_sc_tls_registration reg_a =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x21u);
    const struct vos_sc_tls_registration reg_b =
        make_reg(2u, "service-client", "service.example", cfg_digest, 0x61u);

    struct vos_sc_context_handle h_a;
    struct vos_sc_context_handle h_b;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a, &h_a) == VOS_SC_OK, "reg ctx A");
    CHECK(vos_sc_register_tls_context(&vault, &reg_b, &h_b) == VOS_SC_OK, "reg ctx B");

    /* Reinitialize identifiers with a different channel key and the same custody key. */
    struct vos_sc_vault restart;
    CHECK(vos_sc_vault_init(&restart, hmac_key, custody_key, cfg_digest, 2u) == VOS_SC_OK,
          "restart custody");
    struct vos_sc_tls_registration new_key = reg_a;
    new_key.traffic_key[0] ^= 1u;
    struct vos_sc_context_handle fresh;
    CHECK(vos_sc_register_tls_context(&restart, &new_key, &fresh) == VOS_SC_OK &&
          fresh.context_id == h_a.context_id && fresh.lifecycle_epoch == h_a.lifecycle_epoch &&
          fresh.slot == h_a.slot, "restart repeats public identifiers");
    struct vos_sc_session rekeyed;
    CHECK(vos_sc_session_open(&rekeyed, &restart, &h_a, cfg_digest) == VOS_SC_ERR_HANDLE_AUTH,
          "prior channel handle rejected on restart");
    CHECK(vos_sc_session_open(&rekeyed, &restart, &fresh, cfg_digest) == VOS_SC_OK,
          "fresh context succeeds after restart");
    restart.next_context_id = UINT64_MAX;
    CHECK(vos_sc_register_tls_context(&restart, &reg_b, &fresh) == VOS_SC_ERR_CAPACITY,
          "no context id rollover");
    restart.lifecycle_epoch = UINT64_MAX;
    CHECK(vos_sc_advance_lifecycle(&restart) == VOS_SC_ERR_CAPACITY && !restart.initialized,
          "no lifecycle rollover");

    /* Recompute the fixture binding from the registered key and exact input bytes. */
    uint8_t exp_a[VOS_ATLS_EXPORTER_BYTES];
    uint8_t exp_b[VOS_ATLS_EXPORTER_BYTES];
    CHECK(vos_sc_derive_exporter_for_test(&vault, &h_a, exp_a) == VOS_SC_OK, "exp A");
    CHECK(vos_sc_derive_exporter_for_test(&vault, &h_b, exp_b) == VOS_SC_OK, "exp B");
    CHECK(memcmp(exp_a, exp_b, VOS_ATLS_EXPORTER_BYTES) != 0,
          "distinct traffic keys derive distinct exporters");

    uint8_t expected_input[VOS_SC_EXPORTER_LABEL_BYTES + 2u];
    memcpy(expected_input, VOS_SC_EXPORTER_LABEL, VOS_SC_EXPORTER_LABEL_BYTES);
    expected_input[VOS_SC_EXPORTER_LABEL_BYTES] = 0u;
    expected_input[VOS_SC_EXPORTER_LABEL_BYTES + 1u] = 0u;
    uint8_t direct_hmac[VOS_ATLS_EXPORTER_BYTES];
    CHECK(vos_hmac_sha256(reg_a.traffic_key, VOS_SC_KEY_BYTES,
                          expected_input, sizeof(expected_input), direct_hmac) == 1,
          "direct hmac");
    CHECK(memcmp(exp_a, direct_hmac, VOS_ATLS_EXPORTER_BYTES) == 0,
          "fixture binding must match the independently computed HMAC");

    const struct vos_atls_credential cred_a_spec =
        make_cred(1u, "service-client", "service.example",
                  VOS_ATLS_SCOPE_MASK_SOFTWARE | VOS_ATLS_SCOPE_MASK_UNIT, 3u, 100u, 0u);
    const struct vos_atls_credential cred_b_spec =
        make_cred(2u, "service-client", "service.example",
                  VOS_ATLS_SCOPE_MASK_SOFTWARE | VOS_ATLS_SCOPE_MASK_UNIT, 3u, 100u, 1u);
    struct vos_sc_cred_handle kh_a;
    struct vos_sc_cred_handle kh_b;
    CHECK(vos_sc_register_credential(&vault, &cred_a_spec, &kh_a) == VOS_SC_OK, "reg cred A");
    CHECK(vos_sc_register_credential(&vault, &cred_b_spec, &kh_b) == VOS_SC_OK, "reg cred B");

    /* Delegated credential shares account 0 and tightens ceiling to 2. */
    const struct vos_atls_credential child_a_spec =
        make_cred(1u, "service-client", "service.example",
                  VOS_ATLS_SCOPE_MASK_SOFTWARE | VOS_ATLS_SCOPE_MASK_UNIT, 2u, 100u, 0u);
    struct vos_sc_cred_handle kh_a_child;
    CHECK(vos_sc_delegate_credential(&vault, &kh_a, &child_a_spec, &kh_a_child) == VOS_SC_OK,
          "delegate cred A");

    struct vos_atls_profile profile;
    vos_atls_profile_default_init(&profile);
    const struct vos_atls_cred_policy cp = make_cred_policy();
    const uint8_t req_tag[4] = { 1u, 2u, 3u, 4u };
    const struct vos_atls_client_request req_sw =
        make_req("service-client", VOS_ATLS_SCOPE_SOFTWARE, req_tag, 4u);
    const struct vos_atls_client_request req_unit =
        make_req("service-client", VOS_ATLS_SCOPE_UNIT, req_tag, 4u);
    const struct vos_atls_appraisal_policy pol_sw =
        make_policy("service-client", 7u, 0u, NULL);
    const struct vos_atls_appraisal_policy pol_unit_a =
        make_policy("service-client", 7u, 1u, "enroll-A");

    /* 1. End-to-end software-policy flow on ctx A. */
    struct vos_sc_session sess_a;
    CHECK(vos_sc_session_open(&sess_a, &vault, &h_a, cfg_digest) == VOS_SC_OK, "open sess A");
    uint8_t chal_wire[VOS_ATLS_MAX_CHALLENGE_WIRE_BYTES];
    size_t chal_len = 0u;
    struct vos_sc_session clone = sess_a;
    struct vos_sc_vault full = vault;
    full.spent_context_count = VOS_SC_MAX_SPENT_CONTEXTS;
    for (uint32_t i = 0u; i < full.spent_context_count; ++i) {
        full.spent_contexts[i] = 100u + i;
    }
    memset(chal_wire, 0xA5, sizeof(chal_wire));
    CHECK(vos_sc_session_begin(&clone, &full, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a", 10u, 1u, 10u,
                               chal_wire, 0u, &chal_len) == VOS_SC_ERR_ATLS &&
          clone.conn.phase == VOS_ATLS_PHASE_CLOSED, "bad capacity precedes full vault");
    clone = sess_a;
    CHECK(vos_sc_session_begin(&clone, &full, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_ERR_CAPACITY &&
          clone.conn.phase == VOS_ATLS_PHASE_CLOSED && clone.conn.used_context_count == 0u &&
          clone.conn.used_nonce_count == 0u && chal_wire[0] == 0xA5u && chal_len == 0u &&
          full.contexts[h_a.slot].appraisal_pending == 0u, "full vault refuses before publication");
    clone = sess_a;
    clone.conn.phase = VOS_ATLS_PHASE_WAITING;
    CHECK(vos_sc_session_begin(&clone, &full, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a", 10u, 1u, 10u,
                               NULL, 0u, NULL) == VOS_SC_ERR_ATLS &&
          clone.conn.phase == VOS_ATLS_PHASE_WAITING, "phase error preserves pending attempt");
    clone = sess_a;
    CHECK(vos_sc_session_begin(&clone, &full, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a", 10u, 1u, 10u,
                               NULL, 0u, NULL) == VOS_SC_ERR_CAPACITY &&
          clone.conn.used_context_count == 0u && clone.conn.used_nonce_count == 0u,
          "full vault refuses without optional wire");
    clone = sess_a;
    CHECK(vos_sc_session_begin(&sess_a, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin sess A sw");
    CHECK(sess_a.conn.used_context_count == 1u && sess_a.conn.used_contexts[0] == h_a.context_id &&
          vault.spent_context_count == 1u && vault.spent_contexts[0] == h_a.context_id,
          "spend in both the connection and the vault");
    CHECK(vos_sc_session_begin(&clone, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce-copy", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_ERR_SPENT_CONTEXT &&
          clone.conn.used_context_count == 0u && vault.spent_context_count == 1u,
          "fresh session copy cannot spend a second time");
    clone = sess_a;
    CHECK(vos_sc_session_begin(&clone, &full, &profile, &pol_sw,
                               NULL, 0u, 1u, 10u, NULL, 0u, NULL) == VOS_SC_ERR_SPENT_CONTEXT &&
          clone.conn.phase == VOS_ATLS_PHASE_CLOSED && clone.conn.used_nonce_count == 1u,
          "local spend precedes phase and nonce errors with a different vault copy");

    /* Unauthenticated fetch fallback before decide MUST fail. */
    const uint8_t obj_bytes[8] = { 'v', 'o', 's', '-', 'd', 'a', 't', 'a' };
    struct vos_atls_fetch_request freq;
    memset(&freq, 0, sizeof(freq));
    freq.object_id_len = 4u;
    memcpy(freq.object_id, "objA", 4u);
    freq.manifest_ref_len = 4u;
    memcpy(freq.manifest_ref, "manA", 4u);
    CHECK(vos_sha256(obj_bytes, sizeof(obj_bytes), freq.expected_digest) == 1, "sha256 obj");
    uint8_t freq_wire[VOS_ATLS_MAX_FETCH_REQ_WIRE_BYTES];
    size_t freq_len = 0u;
    CHECK(vos_atls_encode_fetch_request(&profile, &freq, freq_wire, sizeof(freq_wire), &freq_len) ==
              VOS_ATLS_OK,
          "encode fetch req");
    uint8_t frep_wire[VOS_ATLS_MAX_FETCH_REP_WIRE_BYTES];
    size_t frep_len = 0u;
    CHECK(vos_sc_session_fetch_one(&sess_a, &vault, &profile, 2u, freq_wire, freq_len,
                                   1u, 1u, obj_bytes, (uint32_t)sizeof(obj_bytes),
                                   frep_wire, sizeof(frep_wire), &frep_len) ==
              VOS_SC_ERR_CREDENTIAL_AUTH,
          "unauthenticated fetch before decide refused");
    /* Re-open fresh session on new ctx A2 for clean software flow. */
    const struct vos_sc_tls_registration reg_a2 =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x22u);
    struct vos_sc_context_handle h_a2;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a2, &h_a2) == VOS_SC_OK, "reg ctx A2");
    CHECK(vos_sc_session_open(&sess_a, &vault, &h_a2, cfg_digest) == VOS_SC_OK, "open A2");
    CHECK(vos_sc_session_begin(&sess_a, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-a2", 11u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin A2 sw");

    uint8_t ev_wire[VOS_ATLS_MAX_EVIDENCE_WIRE_BYTES];
    size_t ev_len = 0u;
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_a_child, &h_a2, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_OK,
          "quote A2 sw");
    CHECK(vault.account_charges[0] == 1u && vault.broker.account_used[0] == 1u,
          "quote charged account 0 once");

    struct vos_sc_vault compromised = vault;
    struct vos_sc_session waiting = sess_a;
    CHECK(vos_sc_mark_key_exposed(&compromised, &h_a2) == VOS_SC_OK, "expose before appraisal");
    CHECK(vos_sc_session_decide(&waiting, &compromised, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) == VOS_SC_ERR_KEY_CUSTODY, "refuse after exposure");
    waiting = sess_a;
    CHECK(vos_sc_session_decide(&sess_a, &vault, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) == VOS_SC_OK,
          "decide A2 sw");
    CHECK(vos_sc_session_decide(&waiting, &vault, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) != VOS_SC_OK, "reject copied waiting session");
    CHECK(sess_a.attested_open == 1u && sess_a.conn.phase == VOS_ATLS_PHASE_OPEN,
          "session A2 open");

    if (traces) {
        return delivery_traces(&vault, &sess_a, &profile);
    }
    CHECK(test_local_delivery(&vault, &sess_a, &h_b, &profile, &freq, freq_wire, freq_len,
                              obj_bytes, sizeof(obj_bytes)) == 0, "local delivery campaign");

    /* Multiple binding faults must close before the protocol advances. */
    struct vos_sc_session bad = sess_a;
    bad.bound_handle.sealed = 0u;
    bad.expected_config_digest[0] ^= 1u;
    bad.bound_lifecycle_epoch ^= 1u;
    CHECK(vos_sc_session_begin(&bad, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce", 5u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_ERR_TEARDOWN &&
          bad.conn.phase == VOS_ATLS_PHASE_CLOSED && bad.attested_open == 1u,
          "begin checks epoch first and leaves the attestation flag alone");
    bad.bound_lifecycle_epoch = vault.lifecycle_epoch;
    bad.conn.phase = VOS_ATLS_PHASE_OPEN;
    CHECK(vos_sc_session_decide(&bad, &vault, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) == VOS_SC_ERR_CONFIG_DIGEST &&
          bad.conn.phase == VOS_ATLS_PHASE_CLOSED && bad.attested_open == 0u,
          "decide consumes the flag and checks configuration before the handle");
    bad = sess_a;
    bad.bound_handle.sealed = 0u;
    CHECK(vos_sc_session_fetch_one(&bad, &vault, &profile, 3u, freq_wire, freq_len,
                                   1u, 1u, obj_bytes, (uint32_t)sizeof(obj_bytes),
                                   frep_wire, sizeof(frep_wire), &frep_len) == VOS_SC_ERR_HANDLE_AUTH &&
          bad.conn.phase == VOS_ATLS_PHASE_CLOSED && bad.attested_open == 0u && frep_len == 0u,
          "fetch consumes the flag and closes on a rejected handle without a reply");

    CHECK(vos_sc_session_fetch_one(&sess_a, &vault, &profile, 3u, freq_wire, freq_len,
                                   1u, 1u, obj_bytes, (uint32_t)sizeof(obj_bytes),
                                   frep_wire, sizeof(frep_wire), &frep_len) == VOS_SC_OK,
          "bounded fetch A2 succeeds");
    CHECK(sess_a.conn.phase == VOS_ATLS_PHASE_CLOSED, "fetch closes A2");
    CHECK(vos_sc_session_fetch_one(&sess_a, &vault, &profile, 3u, freq_wire, freq_len,
                                   1u, 1u, obj_bytes, (uint32_t)sizeof(obj_bytes),
                                   frep_wire, sizeof(frep_wire), &frep_len) != VOS_SC_OK,
          "second fetch on A2 refused");

    /* 2. A2 -> B -> A2 cycle refused even with fresh nonce, and fresh open on spent A2 refused. */
    CHECK(vos_sc_session_reconnect(&sess_a, &vault, &h_b, cfg_digest) == VOS_SC_OK,
          "reconnect A2 -> B");
    CHECK(sess_a.conn.used_context_count == 1u && sess_a.conn.used_contexts[0] == h_a2.context_id,
          "new session starts empty and preserves its own history across reconnect");
    CHECK(vos_sc_session_reconnect(&sess_a, &vault, &h_a2, cfg_digest) ==
              VOS_SC_ERR_SPENT_CONTEXT,
          "A2 -> B -> A2 cycle refused");
    struct vos_sc_session fresh_spent;
    CHECK(vos_sc_session_open(&fresh_spent, &vault, &h_a2, cfg_digest) ==
              VOS_SC_ERR_SPENT_CONTEXT,
          "fresh session open on spent A2 refused");

    /* 3. End-to-end origin-scoped unit policy flow on A3, while unit B is refused. */
    const struct vos_sc_tls_registration reg_a3 =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x23u);
    struct vos_sc_context_handle h_a3;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a3, &h_a3) == VOS_SC_OK, "reg ctx A3");
    struct vos_sc_session sess_a_unit;
    CHECK(vos_sc_session_open(&sess_a_unit, &vault, &h_a3, cfg_digest) == VOS_SC_OK,
          "open A3 unit");
    CHECK(vos_sc_session_begin(&sess_a_unit, &vault, &profile, &pol_unit_a,
                               (const uint8_t *)"nonce-u-a3", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin A3 unit");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_a_child, &h_a3, &req_unit,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_OK,
          "quote A3 unit");
    CHECK(vos_sc_session_decide(&sess_a_unit, &vault, &profile, &pol_unit_a, hmac_key,
                                2u, ev_wire, ev_len) == VOS_SC_OK,
          "decide A3 unit accepts");
    vos_sc_session_close(&sess_a_unit, &vault);

    /* Child ceiling (2) is now exhausted! Third quote with child MUST fail. */
    const struct vos_sc_tls_registration reg_a4 =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x24u);
    struct vos_sc_context_handle h_a4;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a4, &h_a4) == VOS_SC_OK, "reg ctx A4");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_a_child, &h_a4, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_ERR_CREDENTIAL_AUTH,
          "child credential ceiling enforced");

    /* Unit B on its own session is accepted under software policy, refused under unit_A policy. */
    struct vos_sc_session sess_b_sw;
    CHECK(vos_sc_session_open(&sess_b_sw, &vault, &h_b, cfg_digest) == VOS_SC_OK, "open B sw");
    CHECK(vos_sc_session_begin(&sess_b_sw, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce-sw-b", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin B sw");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_b, &h_b, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_OK,
          "quote B sw");
    CHECK(vos_sc_session_decide(&sess_b_sw, &vault, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) == VOS_SC_OK,
          "software policy accepts unit B on B session");

    const struct vos_sc_tls_registration reg_b2 =
        make_reg(2u, "service-client", "service.example", cfg_digest, 0x62u);
    struct vos_sc_context_handle h_b2;
    CHECK(vos_sc_register_tls_context(&vault, &reg_b2, &h_b2) == VOS_SC_OK, "reg ctx B2");
    struct vos_sc_session sess_b_unit;
    CHECK(vos_sc_session_open(&sess_b_unit, &vault, &h_b2, cfg_digest) == VOS_SC_OK, "open B2 unit");
    CHECK(vos_sc_session_begin(&sess_b_unit, &vault, &profile, &pol_unit_a,
                               (const uint8_t *)"nonce-u-b2", 10u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin B2 unit");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_b, &h_b2, &req_unit,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_OK,
          "quote B2 unit");
    CHECK(vos_sc_session_decide(&sess_b_unit, &vault, &profile, &pol_unit_a, hmac_key,
                                2u, ev_wire, ev_len) != VOS_SC_OK,
          "unit policy for A refuses foreign unit B");

    return 0;
}

static int test_custody_refusals_teardown_and_exposure(void)
{
    uint8_t hmac_key[VOS_SC_KEY_BYTES];
    uint8_t custody_key[VOS_SC_KEY_BYTES];
    uint8_t cfg_digest[VOS_SC_DIGEST_BYTES];
    uint8_t wrong_cfg[VOS_SC_DIGEST_BYTES];
    fill_bytes(hmac_key, sizeof(hmac_key), 0x31u);
    fill_bytes(custody_key, sizeof(custody_key), 0x51u);
    fill_bytes(cfg_digest, sizeof(cfg_digest), 0x91u);
    fill_bytes(wrong_cfg, sizeof(wrong_cfg), 0xA1u);

    struct vos_sc_vault vault;
    CHECK(vos_sc_vault_init(&vault, hmac_key, custody_key, cfg_digest, 1u) == VOS_SC_OK,
          "vault init 2");
    CHECK(vos_sc_set_measurement(&vault, 1u, 7u) == VOS_SC_OK, "meas 1");
    CHECK(vos_sc_set_measurement(&vault, 2u, 7u) == VOS_SC_OK, "meas 2");

    /* Ineligible TLS registrations: resumed, early_data, incomplete, unauthenticated, bad cfg. */
    struct vos_sc_context_handle bad_h;
    struct vos_sc_tls_registration bad_resumed =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x11u);
    bad_resumed.resumed = 1u;
    CHECK(vos_sc_register_tls_context(&vault, &bad_resumed, &bad_h) == VOS_SC_ERR_INELIGIBLE_TLS,
          "resumed TLS refused");

    struct vos_sc_tls_registration bad_early =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x12u);
    bad_early.early_data = 1u;
    CHECK(vos_sc_register_tls_context(&vault, &bad_early, &bad_h) == VOS_SC_ERR_INELIGIBLE_TLS,
          "early_data TLS refused");

    struct vos_sc_tls_registration bad_inc =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x13u);
    bad_inc.handshake_complete = 0u;
    CHECK(vos_sc_register_tls_context(&vault, &bad_inc, &bad_h) == VOS_SC_ERR_INELIGIBLE_TLS,
          "incomplete handshake refused");

    struct vos_sc_tls_registration bad_unauth =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x14u);
    bad_unauth.server_authenticated = 0u;
    CHECK(vos_sc_register_tls_context(&vault, &bad_unauth, &bad_h) == VOS_SC_ERR_INELIGIBLE_TLS,
          "unauthenticated server refused");

    struct vos_sc_tls_registration bad_cfg_reg =
        make_reg(1u, "service-client", "service.example", wrong_cfg, 0x15u);
    CHECK(vos_sc_register_tls_context(&vault, &bad_cfg_reg, &bad_h) == VOS_SC_ERR_CONFIG_DIGEST,
          "config digest mismatch on registration refused");

    /* Register valid contexts A, A_conc, and B. */
    const struct vos_sc_tls_registration reg_a =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x71u);
    const struct vos_sc_tls_registration reg_a_conc =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x72u);
    const struct vos_sc_tls_registration reg_b =
        make_reg(2u, "service-client", "service.example", cfg_digest, 0x73u);
    struct vos_sc_context_handle h_a;
    struct vos_sc_context_handle h_a_conc;
    struct vos_sc_context_handle h_b;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a, &h_a) == VOS_SC_OK, "reg A");
    CHECK(vos_sc_register_tls_context(&vault, &reg_a_conc, &h_a_conc) == VOS_SC_OK, "reg A_conc");
    CHECK(vos_sc_register_tls_context(&vault, &reg_b, &h_b) == VOS_SC_OK, "reg B");

    const struct vos_atls_credential cred_a_spec =
        make_cred(1u, "service-client", "service.example",
                  VOS_ATLS_SCOPE_MASK_SOFTWARE, 10u, 100u, 0u);
    const struct vos_atls_credential cred_b_spec =
        make_cred(2u, "service-client", "service.example",
                  VOS_ATLS_SCOPE_MASK_SOFTWARE, 10u, 100u, 1u);
    struct vos_sc_cred_handle kh_a;
    struct vos_sc_cred_handle kh_b;
    CHECK(vos_sc_register_credential(&vault, &cred_a_spec, &kh_a) == VOS_SC_OK, "reg cred A");
    CHECK(vos_sc_register_credential(&vault, &cred_b_spec, &kh_b) == VOS_SC_OK, "reg cred B");

    struct vos_atls_profile profile;
    vos_atls_profile_default_init(&profile);
    const struct vos_atls_cred_policy cp = make_cred_policy();
    const struct vos_atls_appraisal_policy pol_sw =
        make_policy("service-client", 7u, 0u, NULL);

    /* Config digest mismatch on session open refused. */
    struct vos_sc_session sess_bad_cfg;
    CHECK(vos_sc_session_open(&sess_bad_cfg, &vault, &h_a, wrong_cfg) == VOS_SC_ERR_CONFIG_DIGEST,
          "session open refuses wrong config digest");

    /* Foreign/forged handle lookup refused. */
    struct vos_sc_context_handle forged_h = h_a;
    forged_h.handle_mac[0] ^= 0x55u;
    struct vos_sc_session sess_forged;
    CHECK(vos_sc_session_open(&sess_forged, &vault, &forged_h, cfg_digest) ==
              VOS_SC_ERR_HANDLE_AUTH,
          "forged handle MAC refused");

    /* Foreign unit credential handle refused on ctx A. */
    struct vos_sc_session sess_a;
    CHECK(vos_sc_session_open(&sess_a, &vault, &h_a, cfg_digest) == VOS_SC_OK, "open A");
    uint8_t chal_wire[VOS_ATLS_MAX_CHALLENGE_WIRE_BYTES];
    size_t chal_len = 0u;
    CHECK(vos_sc_session_begin(&sess_a, &vault, &profile, &pol_sw,
                               (const uint8_t *)"nonce-1", 7u, 1u, 10u,
                               chal_wire, sizeof(chal_wire), &chal_len) == VOS_SC_OK,
          "begin A");
    uint8_t ev_wire[VOS_ATLS_MAX_EVIDENCE_WIRE_BYTES];
    size_t ev_len = 0u;
    const uint8_t dummy_req[4] = { 1u, 2u, 3u, 4u };
    const struct vos_atls_client_request req_sw =
        make_req("service-client", VOS_ATLS_SCOPE_SOFTWARE, dummy_req, 4u);
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_b, &h_a, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_ERR_CREDENTIAL_AUTH,
          "foreign unit credential handle refused for A");

    /* Caller-supplied exporter attempt via 32-byte request payload MUST NOT override derived exporter. */
    uint8_t exp_a[VOS_ATLS_EXPORTER_BYTES];
    CHECK(vos_sc_derive_exporter_for_test(&vault, &h_a, exp_a) == VOS_SC_OK, "exp A");
    const struct vos_atls_client_request spoof_req =
        make_req("service-client", VOS_ATLS_SCOPE_SOFTWARE, exp_a, VOS_ATLS_EXPORTER_BYTES);
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_a, &h_a_conc, &spoof_req,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_OK,
          "quote on concurrent A_conc succeeds with A_conc exporter");
    struct vos_atls_evidence decoded_ev;
    CHECK(vos_atls_decode_evidence(&profile, ev_wire, ev_len, &decoded_ev) == VOS_ATLS_OK,
          "decode conc evidence");
    CHECK(memcmp(decoded_ev.exporter, exp_a, VOS_ATLS_EXPORTER_BYTES) != 0,
          "caller-supplied 32-byte payload never replaces protected exporter");
    CHECK(vos_sc_session_decide(&sess_a, &vault, &profile, &pol_sw, hmac_key,
                                2u, ev_wire, ev_len) != VOS_SC_OK,
          "parallel-session exporter swap refused");

    /* Post-teardown handle use refused (quote, open, decide). */
    CHECK(vos_sc_teardown_context(&vault, &h_a_conc) == VOS_SC_OK, "teardown A_conc");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_a, &h_a_conc, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_ERR_TEARDOWN,
          "post-teardown handle quote refused");
    CHECK(vos_sc_session_open(&sess_forged, &vault, &h_a_conc, cfg_digest) == VOS_SC_ERR_TEARDOWN,
          "post-teardown handle open refused");

    /* Key-exposure flag refuses custody operations. */
    CHECK(vos_sc_mark_key_exposed(&vault, &h_b) == VOS_SC_OK, "mark B key exposed");
    CHECK(vos_sc_quote_session(&vault, &profile, &cp, &kh_b, &h_b, &req_sw,
                               chal_wire, chal_len,
                               ev_wire, sizeof(ev_wire), &ev_len) == VOS_SC_ERR_KEY_CUSTODY,
          "key-exposed context refused for quote");

    /* Lifecycle / generation retirement invalidates remaining live handles. */
    const struct vos_sc_tls_registration reg_a5 =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x75u);
    struct vos_sc_context_handle h_a5;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a5, &h_a5) == VOS_SC_OK, "reg A5");
    CHECK(vos_sc_retire_unit_generation(&vault, 1u, 8u) == VOS_SC_OK, "retire unit 1 gen 8");
    CHECK(vos_sc_session_open(&sess_forged, &vault, &h_a5, cfg_digest) == VOS_SC_ERR_TEARDOWN,
          "generation change retires active handles for unit");

    /* Global lifecycle advance invalidates all handles from previous epoch. */
    const struct vos_sc_tls_registration reg_a6 =
        make_reg(1u, "service-client", "service.example", cfg_digest, 0x76u);
    struct vos_sc_context_handle h_a6;
    CHECK(vos_sc_register_tls_context(&vault, &reg_a6, &h_a6) == VOS_SC_OK, "reg A6");
    CHECK(vos_sc_advance_lifecycle(&vault) == VOS_SC_OK, "advance lifecycle");
    CHECK(vos_sc_session_open(&sess_forged, &vault, &h_a6, cfg_digest) == VOS_SC_ERR_TEARDOWN,
          "lifecycle advance invalidates old-epoch handles");

    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--delivery-traces") == 0) {
        return test_end_to_end_software_and_unit_flows(1);
    }
    if (test_end_to_end_software_and_unit_flows(0) != 0) {
        return 1;
    }
    if (test_custody_refusals_teardown_and_exposure() != 0) {
        return 1;
    }
    printf("session_custody_test: ok\n");
    return 0;
}
