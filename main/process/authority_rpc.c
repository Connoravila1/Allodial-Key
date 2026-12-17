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
//   authority_signup         {wallet?, context, generation, challenge, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey, hash_pubkey, ...}
//   authority_chain          {wallet?, context, generation, series, length, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, anchor, ...}
//   authority_contact        {wallet?, context, address, sequence, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, ...}
//   then, after any of the last five:
//   authority_signature      {ae_host_entropy}             -> 64-byte BIP340 signature over id
//
// The sign-up, chain and contact requests compose their statements (docs/PROTOCOL.md) from keys and
// values the device derives itself; authority_sign refuses a message that begins like any of them.
//
// Every request is shown in full and needs the user's accept on the last page.  Only the source that
// sent a request may continue its exchange: a message from another source is refused and the exchange
// goes on.

// Optional wallet (default 0) and, if wanted, a required generation
static bool get_indexes(jade_process_t* process, const CborValue* params, uint32_t* wallet, uint32_t* generation)
{
    *wallet = 0;
    if (rpc_has_field_data("wallet", params) && (!rpc_get_uint32("wallet", params, wallet) || *wallet > AUTH_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid wallet");
        return false;
    }
    if (generation
        && (!rpc_get_uint32("generation", params, generation) || *generation > AUTH_GENERATION_MAX)) {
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

// A counter field (contact sequence, chain series) of at most AUTH_SEQUENCE_MAX
static bool get_counter(jade_process_t* process, const CborValue* params, const char* field, uint32_t* value)
{
    if (!rpc_get_uint32(field, params, value) || *value > AUTH_SEQUENCE_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid counter");
        return false;
    }
    return true;
}

static bool get_host_commitment(jade_process_t* process, const CborValue* params, uint8_t commitment[AUTH_COMMITMENT_LEN])
{
    if (!rpc_get_n_bytes("ae_host_commitment", params, AUTH_COMMITMENT_LEN, commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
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

// {pubkey, hash_pubkey}
typedef struct {
    uint8_t pubkey[AUTH_PUBKEY_LEN];
    uint8_t hash_pubkey[AUTH_HS_PK_LEN];
} owner_keys_reply_t;

void authority_owner_keys_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const owner_keys_reply_t* const r = (const owner_keys_reply_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    add_bytes_to_map(&map, "hash_pubkey", r->hash_pubkey, sizeof(r->hash_pubkey));
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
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

    // The owner key is a pair: the curve key, and the hash-based key the
    // recognizer also stores, so that owner signatures never rest on the curve alone
    owner_keys_reply_t reply;
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    const bool ok = authority_owner_pubkey(wallet, context, context_len, reply.pubkey)
        && authority_owner_hashkey(wallet, context, context_len, &hkey);
    if (ok) {
        auth_hs_public(&hkey, reply.hash_pubkey);
    }
    SENSITIVE_POP(&hkey);
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    uint8_t buf[128];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_owner_keys_reply);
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
    uint8_t hash_rdev[AUTH_HS_N];
    uint8_t hash_pubkey[AUTH_HS_PK_LEN];
    bool has_everyday;
    uint8_t everyday_pubkey[AUTH_PUBKEY_LEN];
    bool has_anchor;
    uint8_t anchor[AUTH_HASH_LEN];
} commit_reply_t;

void authority_commit_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const commit_reply_t* const r = (const commit_reply_t*)ctx;

    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 5 + (r->has_everyday ? 1 : 0) + (r->has_anchor ? 1 : 0));
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "signer_commitment", r->signer_commitment, sizeof(r->signer_commitment));
    add_bytes_to_map(&map, "hash_rdev", r->hash_rdev, sizeof(r->hash_rdev));
    add_bytes_to_map(&map, "hash_pubkey", r->hash_pubkey, sizeof(r->hash_pubkey));
    add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    if (r->has_everyday) {
        add_bytes_to_map(&map, "everyday_pubkey", r->everyday_pubkey, sizeof(r->everyday_pubkey));
    }
    if (r->has_anchor) {
        add_bytes_to_map(&map, "anchor", r->anchor, sizeof(r->anchor));
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

#define HASH_SIG_PART_LEN 2048
#define HASH_SIG_PARTS ((AUTH_HS_SIG_LEN + HASH_SIG_PART_LEN - 1) / HASH_SIG_PART_LEN)

// {signature, hash_signature_parts} and, over QR only, {..., hash_signature}
typedef struct {
    uint8_t signature[AUTH_SIG_LEN];
    const uint8_t* hash_signature; // the whole hash signature, or NULL to have it fetched in parts
} signature_reply_t;

void authority_signature_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const signature_reply_t* const r = (const signature_reply_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->hash_signature ? 3 : 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "signature", r->signature, sizeof(r->signature));
    add_uint_to_map(&map, "hash_signature_parts", HASH_SIG_PARTS);
    if (r->hash_signature) {
        add_bytes_to_map(&map, "hash_signature", r->hash_signature, AUTH_HS_SIG_LEN);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// Owner signature on reply->id, after the request has been approved.  Two
// signatures on the same id: BIP340 with anti-exfil, and the hash-based one,
// whose randomizer mixes the device's part (sent with the commitment) with
// the host's entropy, so neither side can steer it and the rest of it is
// fully determined.  The hash signature is too large for one reply and goes
// out in parts, each asked for in order (over QR it is in the reply itself).
static void owner_signature(jade_process_t* process, const uint32_t wallet, const char* context,
    const size_t context_len, const uint8_t host_commitment[AUTH_COMMITMENT_LEN], commit_reply_t* reply)
{
    // The exchange belongs to the source that sent the request
    const jade_msg_source_t source = process->ctx.source;
    uint8_t* hsig = NULL;
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    if (!authority_owner_pubkey(wallet, context, context_len, reply->pubkey)
        || !authority_owner_hashkey(wallet, context, context_len, &hkey)
        || !authority_signer_commit(
            wallet, context, context_len, reply->id, host_commitment, reply->signer_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
        goto cleanup;
    }
    auth_hs_device_part(&hkey, reply->id, sizeof(reply->id), host_commitment, reply->hash_rdev);
    auth_hs_public(&hkey, reply->hash_pubkey);
    uint8_t buf[416];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), reply, authority_commit_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    GET_MSG_PARAMS(process);
    uint8_t host_entropy[AUTH_ENTROPY_LEN];
    if (!rpc_get_n_bytes("ae_host_entropy", &params, sizeof(host_entropy), host_entropy)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
        goto cleanup;
    }
    signature_reply_t sreply = { .hash_signature = NULL };
    if (!authority_sign(wallet, context, context_len, reply->id, host_commitment, host_entropy, sreply.signature)) {
        // Almost always a host error (entropy not matching its commitment);
        // the device's own checks on the signature also end here
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Entropy does not match commitment, or signature check failed");
        goto cleanup;
    }
    uint8_t r[AUTH_HS_N];
    auth_hs_randomizer(reply->hash_rdev, host_entropy, r);
    hsig = JADE_MALLOC(AUTH_HS_SIG_LEN);
    auth_hs_sign(&hkey, reply->id, sizeof(reply->id), r, hsig);
    if (!auth_hs_verify(reply->hash_pubkey, reply->id, sizeof(reply->id), hsig, AUTH_HS_SIG_LEN)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Hash signature check failed");
        goto cleanup;
    }
#ifdef CONFIG_HAS_CAMERA
    if (process->ctx.source == SOURCE_QR) {
        // Over QR the whole hash signature is in this reply, so it is one animated code
        // rather than a round trip for each part (the exchange ends here)
        const size_t qr_buf_len = AUTH_HS_SIG_LEN + 256;
        uint8_t* const qr_buf = JADE_MALLOC_PREFER_SPIRAM(qr_buf_len);
        sreply.hash_signature = hsig;
        jade_process_reply_to_message_result(&process->ctx, qr_buf, qr_buf_len, &sreply, authority_signature_reply);
        free(qr_buf);
        JADE_LOGI("Success");
        goto cleanup;
    }
#endif
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &sreply, authority_signature_reply);

    for (size_t part = 0; part < HASH_SIG_PARTS; ++part) {
        jade_process_load_in_message_from(process, source);
        if (!IS_CURRENT_MESSAGE(process, "authority_hash_signature")) {
            jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_hash_signature'");
            goto cleanup;
        }
        GET_MSG_PARAMS(process);
        uint32_t asked = UINT32_MAX;
        if (!rpc_get_uint32("part", &params, &asked) || asked != part) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Parts are sent in order");
            goto cleanup;
        }
        const size_t off = part * HASH_SIG_PART_LEN;
        const size_t len = (AUTH_HS_SIG_LEN - off < HASH_SIG_PART_LEN) ? AUTH_HS_SIG_LEN - off : HASH_SIG_PART_LEN;
        jade_process_reply_to_message_bytes(&process->ctx, hsig + off, len);
    }
    JADE_LOGI("Success");

cleanup:
    free(hsig);
    SENSITIVE_POP(&hkey);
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
    if (auth_message_is_statement(message, message_len)) {
        // The device composes these itself, from its own keys (authority_signup, _chain, _contact)
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Message is a protocol statement: use its own request");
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

// An account at a recognizer: the statement names the everyday key and the hash-based owner key,
// both the device's own for (wallet, generation, context), so the host cannot name keys of its choosing
void authority_signup_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_signup");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation)
        || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    uint8_t challenge[AUTH_CHALLENGE_LEN];
    if (!rpc_get_n_bytes("challenge", &params, sizeof(challenge), challenge)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid challenge");
        goto cleanup;
    }
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!get_host_commitment(process, &params, host_commitment)) {
        goto cleanup;
    }

    commit_reply_t reply = { .has_everyday = true };
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    const bool ok = authority_everyday_pubkey(wallet, generation, context, context_len, reply.everyday_pubkey)
        && authority_owner_hashkey(wallet, context, context_len, &hkey);
    if (ok) {
        auth_hs_public(&hkey, reply.hash_pubkey);
    }
    SENSITIVE_POP(&hkey);
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = ok ? auth_signup_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, reply.everyday_pubkey,
                                          reply.hash_pubkey, generation, challenge)
                                    : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply.id);
    const auth_request_t req = { .kind = AUTH_REQ_SIGNUP,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply.id,
        .challenge = challenge };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, host_commitment, &reply);

cleanup:
    free(statement);
    return;
}

// A sign-in chain: the device derives the chain from the everyday key it holds (which the host also
// holds) and signs the anchor it computed, so the host's statement cannot name another one
void authority_chain_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_chain");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation, series, length;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation)
        || !get_context(process, &params, context, &context_len) || !get_counter(process, &params, "series", &series)) {
        goto cleanup;
    }
    if (!rpc_get_uint32("length", &params, &length) || length < 1 || length > AUTH_CHAIN_LENGTH_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid length");
        goto cleanup;
    }
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!get_host_commitment(process, &params, host_commitment)) {
        goto cleanup;
    }

    commit_reply_t reply = { .has_anchor = true };
    display_processing_message_activity();
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len
        = authority_chain_anchor(wallet, generation, context, context_len, series, length, reply.anchor)
        ? auth_chain_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, generation, series, reply.anchor, length)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive chain");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply.id);
    const auth_request_t req = { .kind = AUTH_REQ_CHAIN,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply.id,
        .series = series,
        .length = length };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, host_commitment, &reply);

cleanup:
    free(statement);
    return;
}

// The contact address: shown as an address and a number; "none" removes it
void authority_contact_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_contact");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, sequence;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    char address[AUTH_ADDRESS_MAX_LEN + 1];
    size_t address_len = 0;
    if (!get_text(&params, "address", address, AUTH_ADDRESS_MAX_LEN, &address_len)
        || !auth_address_valid(address, address_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid address");
        goto cleanup;
    }
    const bool remove = address_len == 4 && !memcmp(address, "none", 4);
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    if (!get_host_commitment(process, &params, host_commitment)) {
        goto cleanup;
    }

    commit_reply_t reply = { 0 };
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = auth_contact_statement(
        statement, AUTH_MESSAGE_MAX_LEN + 1, remove ? NULL : address, address_len, sequence);
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid contact");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply.id);
    const auth_request_t req = { .kind = AUTH_REQ_CONTACT,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply.id,
        .sequence = sequence,
        .address = remove ? NULL : address,
        .address_len = remove ? 0 : address_len };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, host_commitment, &reply);

cleanup:
    free(statement);
    return;
}
#endif // AMALGAMATED_BUILD
