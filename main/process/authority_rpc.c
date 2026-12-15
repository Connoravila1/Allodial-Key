#ifndef AMALGAMATED_BUILD
#include "../authority.h"
#include "../authority_pages.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/malloc_ext.h"

#include "process_utils.h"

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <string.h>
#include <wally_core.h>

bool show_authority_statement_activity(const auth_statement_t* s, const uint8_t hash[32]);
bool show_authority_share_key_activity(const char* context, size_t context_len, uint32_t index);

static bool context_valid(const char* context, const size_t len)
{
    if (!context || len == 0 || len > AUTH_CONTEXT_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!auth_is_context_char(context[i])) {
            return false;
        }
    }
    return true;
}

// authority_get_pubkey {context, index?} -> 32-byte x-only key, after the user agrees
void authority_get_pubkey_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_pubkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    const char* context = NULL;
    size_t context_len = 0;
    rpc_get_string_ptr("context", &params, &context, &context_len);
    if (!context_valid(context, context_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid context");
        goto cleanup;
    }
    uint32_t index = 0;
    if (rpc_has_field_data("index", &params) && (!rpc_get_uint32("index", &params, &index) || index > AUTH_KEY_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid index");
        goto cleanup;
    }

    // Copy the context: the message buffer is reused by the GUI's wait loop
    char ctx_copy[AUTH_CONTEXT_MAX_LEN];
    memcpy(ctx_copy, context, context_len);
    if (!auth_share_key_pages_count(ctx_copy, context_len, index)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Cannot display context");
        goto cleanup;
    }

    if (!show_authority_share_key_activity(ctx_copy, context_len, index)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to share key");
        goto cleanup;
    }
    display_processing_message_activity();

    uint8_t pubkey[AUTH_PUBKEY_LEN];
    if (!authority_get_pubkey(ctx_copy, context_len, index, pubkey)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    jade_process_reply_to_message_bytes(&process->ctx, pubkey, sizeof(pubkey));
    JADE_LOGI("Success");

cleanup:
    return;
}

typedef struct {
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN];
    uint8_t pubkey[AUTH_PUBKEY_LEN];
    uint8_t id[AUTH_HASH_LEN];
} commit_reply_t;

void authority_commit_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const commit_reply_t* const r = (const commit_reply_t*)ctx;

    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 3);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "signer_commitment", r->signer_commitment, sizeof(r->signer_commitment));
    add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// authority_sign {statement, ae_host_commitment}
//   -> user steps through every page and accepts
//   <- {signer_commitment, pubkey, id}
// authority_signature {ae_host_entropy}
//   <- 64-byte BIP340 signature over id
void authority_sign_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    uint8_t* statement = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_sign");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    const uint8_t* stmt_ptr = NULL;
    size_t stmt_len = 0;
    rpc_get_bytes_ptr("statement", &params, &stmt_ptr, &stmt_len);
    if (!stmt_ptr || stmt_len == 0 || stmt_len > AUTH_MAX_STATEMENT_LEN) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid statement");
        goto cleanup;
    }

    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!rpc_get_n_bytes("ae_host_commitment", &params, sizeof(host_commitment), host_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        goto cleanup;
    }

    // Own copy of the exact bytes: everything shown and signed comes from it
    statement = JADE_MALLOC(stmt_len);
    memcpy(statement, stmt_ptr, stmt_len);

    auth_statement_t s;
    const char* errmsg = auth_statement_parse(statement, stmt_len, false, &s);
    if (errmsg) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, errmsg);
        goto cleanup;
    }

    // A grant's delegate must be a real x-only key
    if (s.type == AUTH_TYPE_GRANT) {
        secp256k1_xonly_pubkey xpk;
        if (!secp256k1_xonly_pubkey_parse(wally_get_secp_context(), &xpk, s.delegate.p)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid delegate key");
            goto cleanup;
        }
    }

    // Never ask for approval of anything that cannot be shown in full
    if (!auth_pages_displayable(&s)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Statement cannot be displayed");
        goto cleanup;
    }

    commit_reply_t reply;
    authority_statement_hash(statement, stmt_len, reply.id);

    if (!show_authority_statement_activity(&s, reply.id)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to sign");
        goto cleanup;
    }
    display_processing_message_activity();

    if (!authority_get_pubkey(s.context.p, s.context.len, s.key_index, reply.pubkey)
        || !authority_signer_commit(
            s.context.p, s.context.len, s.key_index, reply.id, host_commitment, reply.signer_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
        goto cleanup;
    }

    uint8_t buf[256];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_commit_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message(process, true);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    {
        GET_MSG_PARAMS(process);
        uint8_t host_entropy[AUTH_ENTROPY_LEN];
        if (!rpc_get_n_bytes("ae_host_entropy", &params, sizeof(host_entropy), host_entropy)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
            goto cleanup;
        }

        uint8_t sig[AUTH_SIG_LEN];
        if (!authority_sign(
                s.context.p, s.context.len, s.key_index, reply.id, host_commitment, host_entropy, sig)) {
            // Almost always a host error (entropy not matching its commitment);
            // the device's own checks on the signature also end here
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Entropy does not match commitment, or signature check failed");
            goto cleanup;
        }
        jade_process_reply_to_message_bytes(&process->ctx, sig, sizeof(sig));
    }
    JADE_LOGI("Success");

cleanup:
    free(statement);
    return;
}
#endif // AMALGAMATED_BUILD
