#ifndef AMALGAMATED_BUILD
#include "../authority.h"
#include "../authority_pages.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../sensitive.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/malloc_ext.h"

#include "process_utils.h"

#include <string.h>
#include <wally_core.h>

bool show_authority_request_activity(const auth_request_t* req);

// Requests (docs/DESIGN.md, section "What the device does"):
//
//   authority_get_pubkey     {wallet?, context}            -> 32-byte owner key
//   authority_get_watchonly  {wallet?}                     -> {chain_code, pubkey}  (owner branch xpub)
//   authority_get_everyday   {wallet?, generation}         -> {chain_code, privkey} (everyday branch)
//   authority_sign           {wallet?, context, message, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id}
//   authority_replace        {wallet?, context, generation, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey}
//   then, after either of the last two:
//   authority_signature      {ae_host_entropy}             -> 64-byte BIP340 signature over id
//
// Every request is shown in full and needs the user's accept on the last page.

// Optional wallet (default 0) and, if wanted, a required generation
static bool get_indexes(jade_process_t* process, const CborValue* params, uint32_t* wallet, uint32_t* generation)
{
    *wallet = 0;
    if (rpc_has_field_data("wallet", params) && (!rpc_get_uint32("wallet", params, wallet) || *wallet > AUTH_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid wallet");
        return false;
    }
    if (generation
        && (!rpc_get_uint32("generation", params, generation) || *generation > AUTH_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid generation");
        return false;
    }
    return true;
}

// Copies a text field of at most 'max' bytes into 'out' (max + 1 bytes).
// Jade's own string getters treat an embedded NUL as a fatal assertion
// (the device restarts); here it is simply invalid input.
static bool get_text(const CborValue* params, const char* field, char* out, const size_t max, size_t* len)
{
    CborValue v;
    size_t n = 0;
    size_t written = max + 1;
    *len = 0;
    if (cbor_value_map_find_value(params, field, &v) != CborNoError || !cbor_value_is_text_string(&v)
        || cbor_value_calculate_string_length(&v, &n) != CborNoError || n > max
        || cbor_value_copy_text_string(&v, out, &written, NULL) != CborNoError || written != n
        || memchr(out, '\0', n)) {
        return false;
    }
    *len = n;
    return true;
}

// Copies a valid context into 'out' (the message buffer is reused by the GUI's wait loop)
static bool get_context(jade_process_t* process, const CborValue* params, char out[AUTH_CONTEXT_MAX_LEN + 1], size_t* len)
{
    if (!get_text(params, "context", out, AUTH_CONTEXT_MAX_LEN, len) || !auth_context_valid(out, *len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid context");
        return false;
    }
    return true;
}

// Show every page; false (and the request rejected) unless the user accepts
static bool approve(jade_process_t* process, const auth_request_t* req)
{
    if (!auth_pages_count(req)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Request cannot be displayed");
        return false;
    }
    if (!show_authority_request_activity(req)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined");
        return false;
    }
    display_processing_message_activity();
    return true;
}

void authority_get_pubkey_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_pubkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    const auth_request_t req
        = { .kind = AUTH_REQ_SHARE_KEY, .wallet = wallet, .context = context, .context_len = context_len };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    uint8_t pubkey[AUTH_PUBKEY_LEN];
    if (!authority_owner_pubkey(wallet, context, context_len, pubkey)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    jade_process_reply_to_message_bytes(&process->ctx, pubkey, sizeof(pubkey));
    JADE_LOGI("Success");

cleanup:
    return;
}

// {chain_code, <key_name>: key}
typedef struct {
    uint8_t chain_code[AUTH_CHAIN_CODE_LEN];
    uint8_t key[AUTH_EC_PUBKEY_LEN];
    size_t key_len;
    const char* key_name;
} branch_reply_t;

void authority_branch_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const branch_reply_t* const r = (const branch_reply_t*)ctx;

    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "chain_code", r->chain_code, sizeof(r->chain_code));
    add_bytes_to_map(&map, r->key_name, r->key, r->key_len);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_watchonly_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_watchonly");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    if (!get_indexes(process, &params, &wallet, NULL)) {
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_WATCHONLY, .wallet = wallet };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    branch_reply_t reply = { .key_len = AUTH_EC_PUBKEY_LEN, .key_name = "pubkey" };
    if (!authority_watchonly(wallet, reply.chain_code, reply.key)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    uint8_t buf[128];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_branch_reply);
    JADE_LOGI("Success");

cleanup:
    return;
}

void authority_get_everyday_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_everyday");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    if (!get_indexes(process, &params, &wallet, &generation)) {
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_EVERYDAY, .wallet = wallet, .generation = generation };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // The branch's private key goes to the host: that is the point of this
    // request.  It is on a hardened branch, so it gives away nothing else.
    branch_reply_t reply = { .key_len = AUTH_PRIVKEY_LEN, .key_name = "privkey" };
    uint8_t buf[128];
    SENSITIVE_PUSH(&reply, sizeof(reply));
    SENSITIVE_PUSH(buf, sizeof(buf));
    if (authority_everyday_branch(wallet, generation, reply.chain_code, reply.key)) {
        jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_branch_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }
    SENSITIVE_POP(buf);
    SENSITIVE_POP(&reply);

cleanup:
    return;
}

typedef struct {
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN];
    uint8_t pubkey[AUTH_PUBKEY_LEN];
    uint8_t id[AUTH_HASH_LEN];
    bool has_everyday;
    uint8_t everyday_pubkey[AUTH_PUBKEY_LEN];
} commit_reply_t;

void authority_commit_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const commit_reply_t* const r = (const commit_reply_t*)ctx;

    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->has_everyday ? 4 : 3);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "signer_commitment", r->signer_commitment, sizeof(r->signer_commitment));
    add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    if (r->has_everyday) {
        add_bytes_to_map(&map, "everyday_pubkey", r->everyday_pubkey, sizeof(r->everyday_pubkey));
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// Anti-exfil signature of reply->id with the owner key for (wallet, context),
// after the request has been approved: commit, wait for the host's entropy, sign.
static void owner_signature(jade_process_t* process, const uint32_t wallet, const char* context,
    const size_t context_len, const uint8_t host_commitment[AUTH_COMMITMENT_LEN], commit_reply_t* reply)
{
    if (!authority_owner_pubkey(wallet, context, context_len, reply->pubkey)
        || !authority_signer_commit(
            wallet, context, context_len, reply->id, host_commitment, reply->signer_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
        return;
    }
    uint8_t buf[256];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), reply, authority_commit_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message(process, true);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        return;
    }
    GET_MSG_PARAMS(process);
    uint8_t host_entropy[AUTH_ENTROPY_LEN];
    if (!rpc_get_n_bytes("ae_host_entropy", &params, sizeof(host_entropy), host_entropy)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
        return;
    }
    uint8_t sig[AUTH_SIG_LEN];
    if (!authority_sign(wallet, context, context_len, reply->id, host_commitment, host_entropy, sig)) {
        // Almost always a host error (entropy not matching its commitment);
        // the device's own checks on the signature also end here
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Entropy does not match commitment, or signature check failed");
        return;
    }
    jade_process_reply_to_message_bytes(&process->ctx, sig, sizeof(sig));
    JADE_LOGI("Success");
cleanup:
    return;
}

void authority_sign_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* message = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_sign");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    // Own copy: everything shown and signed comes from it
    message = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    size_t message_len = 0;
    if (!get_text(&params, "message", message, AUTH_MESSAGE_MAX_LEN, &message_len)
        || !auth_message_valid(message, message_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid message");
        goto cleanup;
    }
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!rpc_get_n_bytes("ae_host_commitment", &params, sizeof(host_commitment), host_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        goto cleanup;
    }

    commit_reply_t reply = { .has_everyday = false };
    authority_message_hash(context, context_len, message, message_len, reply.id);
    const auth_request_t req = { .kind = AUTH_REQ_SIGN,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .message = message,
        .message_len = message_len,
        .hash = reply.id };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, host_commitment, &reply);

cleanup:
    free(message);
    return;
}

void authority_replace_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_replace");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation)
        || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!rpc_get_n_bytes("ae_host_commitment", &params, sizeof(host_commitment), host_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        goto cleanup;
    }

    // The device derives the new everyday key itself: the host cannot name a key of its choosing
    commit_reply_t reply = { .has_everyday = true };
    if (!authority_everyday_pubkey(wallet, generation, context, context_len, reply.everyday_pubkey)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_replace_hash(context, context_len, generation, reply.everyday_pubkey, reply.id);
    const auth_request_t req = { .kind = AUTH_REQ_REPLACE,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply.id };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, host_commitment, &reply);

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD
