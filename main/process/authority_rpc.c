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

#include <string.h>
#include <wally_core.h>

bool show_authority_message_activity(const char* context, size_t context_len, uint32_t index, const char* message,
    size_t message_len, const uint8_t hash[32]);
bool show_authority_share_key_activity(const char* context, size_t context_len, uint32_t index);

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
    if (!auth_context_valid(context, context_len)) {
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

// authority_sign {context, index?, message, ae_host_commitment}
//   -> user steps through every page and accepts
//   <- {signer_commitment, pubkey, id}       (id: the signed hash)
// authority_signature {ae_host_entropy}
//   <- 64-byte BIP340 signature over id
void authority_sign_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* message = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_sign");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    const char* ctx_ptr = NULL;
    size_t context_len = 0;
    rpc_get_string_ptr("context", &params, &ctx_ptr, &context_len);
    if (!auth_context_valid(ctx_ptr, context_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid context");
        goto cleanup;
    }
    uint32_t index = 0;
    if (rpc_has_field_data("index", &params) && (!rpc_get_uint32("index", &params, &index) || index > AUTH_KEY_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid index");
        goto cleanup;
    }
    const char* msg_ptr = NULL;
    size_t message_len = 0;
    rpc_get_string_ptr("message", &params, &msg_ptr, &message_len);
    if (!auth_message_valid(msg_ptr, message_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid message");
        goto cleanup;
    }
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!rpc_get_n_bytes("ae_host_commitment", &params, sizeof(host_commitment), host_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        goto cleanup;
    }

    // Own copies: the message buffer is reused by the GUI's wait loop, and
    // everything shown and signed comes from these
    char context[AUTH_CONTEXT_MAX_LEN];
    memcpy(context, ctx_ptr, context_len);
    message = JADE_MALLOC(message_len);
    memcpy(message, msg_ptr, message_len);

    // Never ask for approval of anything that cannot be shown in full
    if (!auth_message_pages_count(context, context_len, index, message, message_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Message cannot be displayed");
        goto cleanup;
    }

    commit_reply_t reply;
    authority_message_hash(context, context_len, index, message, message_len, reply.id);

    if (!show_authority_message_activity(context, context_len, index, message, message_len, reply.id)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to sign");
        goto cleanup;
    }
    display_processing_message_activity();

    if (!authority_get_pubkey(context, context_len, index, reply.pubkey)
        || !authority_signer_commit(context, context_len, index, reply.id, host_commitment, reply.signer_commitment)) {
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
        if (!authority_sign(context, context_len, index, reply.id, host_commitment, host_entropy, sig)) {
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
    free(message);
    return;
}
#endif // AMALGAMATED_BUILD
