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
//   authority_get_keyset     {}                            -> {slots, threshold, device_only: [slots], old: [slots]}
//   authority_get_pubkey     {wallet?, context, slot?, old?} -> {pubkey, hash_pubkey} of the seed in the slot
//                                                             (old: of the slot's old seed)
//   authority_get_watchonly  {wallet?, slot?}              -> {chain_code, pubkey}  (owner branch xpub)
//   authority_get_everyday   {wallet?, generation}         -> {chain_code, privkey} (everyday branch), or with
//                                                             more than one seed {branches: [[chain_code, privkey], ...]}
//                                                             one per seed in slot order
//   authority_sign           {wallet?, context, message, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id}
//   authority_replace        {wallet?, context, generation, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey}
//   authority_signup         {wallet?, context, generation, challenge, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey, hash_pubkey, ...}
//   authority_chain          {wallet?, context, generation, series, length, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, anchor, ...}
//   authority_contact        {wallet?, context, address, sequence, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, ...}
//   authority_swap           {wallet?, context, slot, sequence, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, slot_keys, ...}
//   then, after any of the last six:
//   authority_signature      {ae_host_entropy}             -> 64-byte BIP340 signature over id
//
// A key set of n seeds with threshold m (keychain.h): 'signers' lists exactly m distinct slots (1 to n), the
// first m if left out, and each signs the same id, both halves.  'old' (every signing request but the sign-up)
// lists signers, distinct, each of which has an old seed: those sign with it in place of the current one.
// Nothing else comes from an old seed: the keys a swap, a sign-up or a chain names are the current seeds'.  With one signer (the only case for one
// seed) the exchange is exactly the one above.  With 'ae_host_commitments' (a list, one per signer, in the
// order of 'signers') in place of 'ae_host_commitment' the exchange is the listed one: the reply carries
// 'signing' [[signer_commitment, hash_rdev], ...] and 'keys' [[pubkey, hash_pubkey], ...] (the signers', in
// order; for authority_signup all n slots in slot order, with 'threshold' and 'key_set'), the host sends
// 'ae_host_entropies' (a list), the answer is {signatures: [...], hash_signature_parts} and the hash
// signatures are fetched one signer after the other, {signer, part}, the parts in order.
//
// The sign-up, chain, contact and swap requests compose their statements (docs/PROTOCOL.md) from keys and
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

// The signers of a request and the host's commitments (see the header comment)
typedef struct {
    uint8_t n; // the key set: seeds
    uint8_t m; // threshold
    uint8_t count; // signers, == m
    uint8_t slots[AUTH_SLOTS_MAX];
    bool multi; // the list shape of the exchange
    bool old[AUTH_SLOTS_MAX]; // signer i signs with its old seed
    uint8_t host_commitment[AUTH_SLOTS_MAX][AUTH_COMMITMENT_LEN];
} signing_t;

static void request_signers(auth_request_t* req, const signing_t* sg)
{
    req->slots = sg->n;
    req->threshold = sg->m;
    req->signer_count = sg->count;
    memcpy(req->signers, sg->slots, sg->count);
    req->old = 0;
    for (uint8_t i = 0; i < sg->count; ++i) {
        req->old |= sg->old[i] ? (uint16_t)(1u << (sg->slots[i] - 1)) : 0;
    }
}

// A slot of 1 to n, 1 if left out
static bool get_slot(jade_process_t* process, const CborValue* params, uint8_t* slot)
{
    uint32_t v = 1;
    if (rpc_has_field_data("slot", params)
        && (!rpc_get_uint32("slot", params, &v) || v < 1 || v > keychain_slot_count())) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid slot");
        return false;
    }
    *slot = (uint8_t)v;
    return true;
}

// 'signers' (exactly m distinct slots the device holds, the first m if left out) and the commitments
static bool get_signing(jade_process_t* process, const CborValue* params, signing_t* sg)
{
    memset(sg, 0, sizeof(*sg));
    sg->n = keychain_slot_count();
    sg->m = keychain_threshold();
    sg->count = sg->m;
    if (rpc_has_field_data("signers", params)) {
        CborValue arr, item;
        size_t len = 0;
        if (!rpc_get_array("signers", params, &arr, &len) || len != sg->m || cbor_value_enter_container(&arr, &item) != CborNoError) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid signers");
            return false;
        }
        for (size_t i = 0; i < len; ++i) {
            uint64_t v = 0;
            if (!cbor_value_is_unsigned_integer(&item) || cbor_value_get_uint64(&item, &v) != CborNoError || v < 1
                || v > sg->n || cbor_value_advance(&item) != CborNoError) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid signers");
                return false;
            }
            for (size_t j = 0; j < i; ++j) {
                if (sg->slots[j] == v) {
                    jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid signers");
                    return false;
                }
            }
            sg->slots[i] = (uint8_t)v;
        }
    } else {
        for (uint8_t i = 0; i < sg->m; ++i) {
            sg->slots[i] = i + 1;
        }
    }
    if (rpc_has_field_data("old", params)) {
        // signers (a subset of them, once each) that sign with their old seed
        CborValue arr, item;
        size_t len = 0;
        bool ok = rpc_get_array("old", params, &arr, &len) && len <= sg->count
            && cbor_value_enter_container(&arr, &item) == CborNoError;
        for (size_t i = 0; ok && i < len; ++i) {
            uint64_t v = 0;
            ok = cbor_value_is_unsigned_integer(&item) && cbor_value_get_uint64(&item, &v) == CborNoError
                && cbor_value_advance(&item) == CborNoError && v >= 1 && v <= sg->n && keychain_slot_has_old((uint8_t)v);
            size_t j = 0;
            while (ok && j < sg->count && sg->slots[j] != v) {
                ++j;
            }
            ok = ok && j < sg->count && !sg->old[j]; // a signer, and not named twice
            if (ok) {
                sg->old[j] = true;
            }
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
            return false;
        }
    }
    if (rpc_has_field_data("ae_host_commitments", params)) {
        CborValue arr, item;
        size_t len = 0;
        bool ok = !rpc_has_field_data("ae_host_commitment", params)
            && rpc_get_array("ae_host_commitments", params, &arr, &len) && len == sg->count
            && cbor_value_enter_container(&arr, &item) == CborNoError;
        for (size_t i = 0; ok && i < len; ++i) {
            size_t n = AUTH_COMMITMENT_LEN;
            ok = cbor_value_is_byte_string(&item) && cbor_value_get_string_length(&item, &n) == CborNoError
                && n == AUTH_COMMITMENT_LEN
                && cbor_value_copy_byte_string(&item, sg->host_commitment[i], &n, &item) == CborNoError
                && n == AUTH_COMMITMENT_LEN;
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitments");
            return false;
        }
        sg->multi = true;
    } else if (sg->count == 1 && rpc_get_n_bytes("ae_host_commitment", params, AUTH_COMMITMENT_LEN, sg->host_commitment[0])) {
        sg->multi = false;
    } else {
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

// {slots, threshold, device_only: [slot, ...], old: [slot, ...]}: what the key set is, no key and nothing to approve
void authority_keyset_reply(const void* ctx, CborEncoder* container)
{
    (void)ctx;
    CborEncoder map, arr;
    CborError cberr = cbor_encoder_create_map(container, &map, 4);
    JADE_ASSERT(cberr == CborNoError);
    add_uint_to_map(&map, "slots", keychain_slot_count());
    add_uint_to_map(&map, "threshold", keychain_threshold());
    uint8_t only = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        only += keychain_slot_device_only(slot) ? 1 : 0;
    }
    cberr = cbor_encode_text_stringz(&map, "device_only");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, only);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (keychain_slot_device_only(slot)) {
            cberr = cbor_encode_uint(&arr, slot);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    uint8_t old = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        old += keychain_slot_has_old(slot) ? 1 : 0;
    }
    cberr = cbor_encode_text_stringz(&map, "old");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, old);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (keychain_slot_has_old(slot)) {
            cberr = cbor_encode_uint(&arr, slot);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_keyset_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_keyset");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    uint8_t buf[128];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), NULL, authority_keyset_reply);
    JADE_LOGI("Success");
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
    uint8_t slot;
    bool old = false;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    if (rpc_has_field_data("old", &params)
        && (!rpc_get_bool("old", &params, &old) || (old && !keychain_slot_has_old(slot)))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_SHARE_KEY,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .slots = keychain_slot_count(),
        .slot = slot,
        .old = old ? (uint16_t)(1u << (slot - 1)) : 0 };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // The owner key is a pair: the curve key, and the hash-based key the
    // recognizer also stores, so that owner signatures never rest on the curve alone
    owner_keys_reply_t reply;
    if (!authority_owner_slot_keys(slot, old, wallet, context, context_len, reply.pubkey, reply.hash_pubkey)) {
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
    uint8_t slot;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    const auth_request_t req
        = { .kind = AUTH_REQ_WATCHONLY, .wallet = wallet, .slots = keychain_slot_count(), .slot = slot };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    branch_reply_t reply = { .key_len = AUTH_EC_PUBKEY_LEN, .key_name = "pubkey" };
    if (!authority_watchonly(slot, wallet, reply.chain_code, reply.key)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    uint8_t buf[128];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_branch_reply);
    JADE_LOGI("Success");

cleanup:
    return;
}

// {branches: [[chain_code, privkey], ...]}, one per seed in slot order
typedef struct {
    uint8_t n;
    uint8_t chain_code[AUTH_SLOTS_MAX][AUTH_CHAIN_CODE_LEN];
    uint8_t key[AUTH_SLOTS_MAX][AUTH_PRIVKEY_LEN];
} branches_reply_t;

void authority_branches_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const branches_reply_t* const r = (const branches_reply_t*)ctx;
    CborEncoder map, arr, pair;
    CborError cberr = cbor_encoder_create_map(container, &map, 1);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(&map, "branches");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, r->n);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t i = 0; i < r->n; ++i) {
        cberr = cbor_encoder_create_array(&arr, &pair, 2);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encode_byte_string(&pair, r->chain_code[i], AUTH_CHAIN_CODE_LEN);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encode_byte_string(&pair, r->key[i], AUTH_PRIVKEY_LEN);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_close_container(&arr, &pair);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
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
    const uint8_t n = keychain_slot_count();
    const auth_request_t req
        = { .kind = AUTH_REQ_EVERYDAY, .wallet = wallet, .generation = generation, .slots = n };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // The branch's private key goes to the host: that is the point of this
    // request.  It is on a hardened branch, so it gives away nothing else.
    // With more than one seed there is one branch per seed, and the everyday key needs all of them.
    if (n == 1) {
        branch_reply_t reply = { .key_len = AUTH_PRIVKEY_LEN, .key_name = "privkey" };
        uint8_t buf[128];
        SENSITIVE_PUSH(&reply, sizeof(reply));
        SENSITIVE_PUSH(buf, sizeof(buf));
        if (authority_everyday_branch(1, wallet, generation, reply.chain_code, reply.key)) {
            jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_branch_reply);
            JADE_LOGI("Success");
        } else {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        }
        SENSITIVE_POP(buf);
        SENSITIVE_POP(&reply);
        goto cleanup;
    }
    branches_reply_t* const reply = JADE_CALLOC(1, sizeof(*reply));
    const size_t buf_len = 64 + (size_t)n * (AUTH_CHAIN_CODE_LEN + AUTH_PRIVKEY_LEN + 8);
    uint8_t* const buf = JADE_MALLOC(buf_len);
    SENSITIVE_PUSH(reply, sizeof(*reply));
    SENSITIVE_PUSH(buf, buf_len);
    bool ok = true;
    reply->n = n;
    for (uint8_t slot = 1; ok && slot <= n; ++slot) {
        ok = authority_everyday_branch(slot, wallet, generation, reply->chain_code[slot - 1], reply->key[slot - 1]);
    }
    if (ok) {
        jade_process_reply_to_message_result(&process->ctx, buf, buf_len, reply, authority_branches_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }
    SENSITIVE_POP(buf);
    SENSITIVE_POP(reply);
    free(buf);
    free(reply);

cleanup:
    return;
}

// What the device says before the signatures: id, its commitments and keys, and what the request adds
typedef struct {
    uint8_t count; // signers
    bool multi; // list shape (see the header comment)
    uint8_t signer_commitment[AUTH_SLOTS_MAX][AUTH_SIGNER_COMMITMENT_LEN];
    uint8_t hash_rdev[AUTH_SLOTS_MAX][AUTH_HS_N];
    uint8_t pubkey[AUTH_SLOTS_MAX][AUTH_PUBKEY_LEN]; // the signers'
    uint8_t hash_pubkey[AUTH_SLOTS_MAX][AUTH_HS_PK_LEN];
    uint8_t id[AUTH_HASH_LEN];
    bool has_everyday;
    uint8_t everyday_pubkey[AUTH_PUBKEY_LEN];
    bool has_anchor;
    uint8_t anchor[AUTH_HASH_LEN];
    // sign-up with more than one seed: the keys of every slot, in slot order, and the key set they make
    bool has_key_set;
    uint8_t n;
    uint8_t threshold;
    uint8_t key_set[AUTH_HASH_LEN];
    uint8_t all_pubkey[AUTH_SLOTS_MAX][AUTH_PUBKEY_LEN];
    uint8_t all_hash_pubkey[AUTH_SLOTS_MAX][AUTH_HS_PK_LEN];
    // swap: the new keys of the slot
    bool has_slot_keys;
    uint8_t slot_pubkey[AUTH_PUBKEY_LEN];
    uint8_t slot_hash_pubkey[AUTH_HS_PK_LEN];
} commit_reply_t;

static void encode_key_pair(CborEncoder* arr, const uint8_t* pubkey, const uint8_t* hash_pubkey)
{
    CborEncoder pair;
    CborError cberr = cbor_encoder_create_array(arr, &pair, 2);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_byte_string(&pair, pubkey, AUTH_PUBKEY_LEN);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_byte_string(&pair, hash_pubkey, AUTH_HS_PK_LEN);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(arr, &pair);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_commit_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const commit_reply_t* const r = (const commit_reply_t*)ctx;

    CborEncoder map;
    size_t fields = 5;
    if (r->multi) {
        fields = 3 + (r->has_key_set ? 2 : 0);
    }
    fields += (r->has_everyday ? 1 : 0) + (r->has_anchor ? 1 : 0) + (r->has_slot_keys ? 1 : 0);
    CborError cberr = cbor_encoder_create_map(container, &map, fields);
    JADE_ASSERT(cberr == CborNoError);
    if (!r->multi) {
        add_bytes_to_map(&map, "signer_commitment", r->signer_commitment[0], AUTH_SIGNER_COMMITMENT_LEN);
        add_bytes_to_map(&map, "hash_rdev", r->hash_rdev[0], AUTH_HS_N);
        add_bytes_to_map(&map, "hash_pubkey", r->hash_pubkey[0], AUTH_HS_PK_LEN);
        add_bytes_to_map(&map, "pubkey", r->pubkey[0], AUTH_PUBKEY_LEN);
    } else {
        CborEncoder arr, pair;
        cberr = cbor_encode_text_stringz(&map, "signing");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, r->count);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < r->count; ++i) {
            cberr = cbor_encoder_create_array(&arr, &pair, 2);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encode_byte_string(&pair, r->signer_commitment[i], AUTH_SIGNER_COMMITMENT_LEN);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encode_byte_string(&pair, r->hash_rdev[i], AUTH_HS_N);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encoder_close_container(&arr, &pair);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);

        // The keys: every slot's for a sign-up (the host needs them all for the key set), else the signers'
        const uint8_t keys = r->has_key_set ? r->n : r->count;
        cberr = cbor_encode_text_stringz(&map, "keys");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, keys);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < keys; ++i) {
            if (r->has_key_set) {
                encode_key_pair(&arr, r->all_pubkey[i], r->all_hash_pubkey[i]);
            } else {
                encode_key_pair(&arr, r->pubkey[i], r->hash_pubkey[i]);
            }
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
        if (r->has_key_set) {
            add_uint_to_map(&map, "threshold", r->threshold);
            add_bytes_to_map(&map, "key_set", r->key_set, sizeof(r->key_set));
        }
    }
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    if (r->has_everyday) {
        add_bytes_to_map(&map, "everyday_pubkey", r->everyday_pubkey, sizeof(r->everyday_pubkey));
    }
    if (r->has_anchor) {
        add_bytes_to_map(&map, "anchor", r->anchor, sizeof(r->anchor));
    }
    if (r->has_slot_keys) {
        CborEncoder arr;
        cberr = cbor_encode_text_stringz(&map, "slot_keys");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, 1);
        JADE_ASSERT(cberr == CborNoError);
        encode_key_pair(&arr, r->slot_pubkey, r->slot_hash_pubkey);
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

#define HASH_SIG_PART_LEN 2048
#define HASH_SIG_PARTS ((AUTH_HS_SIG_LEN + HASH_SIG_PART_LEN - 1) / HASH_SIG_PART_LEN)

// {signature, hash_signature_parts} and, over QR only, {..., hash_signature}; with the list shape
// {signatures: [...], hash_signature_parts}
typedef struct {
    uint8_t count;
    bool multi;
    uint8_t signature[AUTH_SLOTS_MAX][AUTH_SIG_LEN];
    const uint8_t* hash_signature; // the whole hash signature, or NULL to have it fetched in parts
} signature_reply_t;

void authority_signature_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const signature_reply_t* const r = (const signature_reply_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->hash_signature ? 3 : 2);
    JADE_ASSERT(cberr == CborNoError);
    if (!r->multi) {
        add_bytes_to_map(&map, "signature", r->signature[0], AUTH_SIG_LEN);
    } else {
        CborEncoder arr;
        cberr = cbor_encode_text_stringz(&map, "signatures");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, r->count);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < r->count; ++i) {
            cberr = cbor_encode_byte_string(&arr, r->signature[i], AUTH_SIG_LEN);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
    }
    add_uint_to_map(&map, "hash_signature_parts", HASH_SIG_PARTS);
    if (r->hash_signature) {
        add_bytes_to_map(&map, "hash_signature", r->hash_signature, AUTH_HS_SIG_LEN);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// The hash-based signature of signer i on reply->id into 'hsig', checked against its public key
static bool hash_sign_one(const signing_t* sg, const uint32_t wallet, const char* context, const size_t context_len,
    const commit_reply_t* reply, const uint8_t host_entropy[AUTH_ENTROPY_LEN], const size_t i, uint8_t* hsig)
{
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    uint8_t r[AUTH_HS_N];
    bool ok = authority_owner_hashkey(sg->slots[i], sg->old[i], wallet, context, context_len, &hkey);
    if (ok) {
        auth_hs_randomizer(reply->hash_rdev[i], host_entropy, r);
        auth_hs_sign(&hkey, reply->id, sizeof(reply->id), r, hsig);
        ok = auth_hs_verify(reply->hash_pubkey[i], reply->id, sizeof(reply->id), hsig, AUTH_HS_SIG_LEN);
    }
    SENSITIVE_POP(&hkey);
    return ok;
}

// Owner signatures by the request's signers on reply->id, after the request has been approved.  Two
// signatures from each: BIP340 with anti-exfil, and the hash-based one,
// whose randomizer mixes the device's part (sent with the commitment) with
// the host's entropy, so neither side can steer it and the rest of it is
// fully determined.  The hash signature is too large for one reply and goes
// out in parts, each asked for in order (over QR, with one signer, it is in the reply itself).  With more than
// one signer the signatures are made one at a time as they are asked for, so only one is ever in memory.
static void owner_signature(jade_process_t* process, const uint32_t wallet, const char* context,
    const size_t context_len, const signing_t* sg, commit_reply_t* reply)
{
    // The exchange belongs to the source that sent the request
    const jade_msg_source_t source = process->ctx.source;
    uint8_t* hsig = NULL;
    uint8_t* buf = NULL;
    signature_reply_t* sreply = NULL;
    uint8_t host_entropy[AUTH_SLOTS_MAX][AUTH_ENTROPY_LEN];
    SENSITIVE_PUSH(host_entropy, sizeof(host_entropy));
    reply->count = sg->count;
    reply->multi = sg->multi;
    for (size_t i = 0; i < sg->count; ++i) {
        const uint8_t slot = sg->slots[i];
        auth_hs_key_t hkey;
        SENSITIVE_PUSH(&hkey, sizeof(hkey));
        const bool ok = authority_owner_pubkey(slot, sg->old[i], wallet, context, context_len, reply->pubkey[i])
            && authority_owner_hashkey(slot, sg->old[i], wallet, context, context_len, &hkey)
            && authority_signer_commit(slot, sg->old[i], wallet, context, context_len, reply->id, sg->host_commitment[i],
                reply->signer_commitment[i]);
        if (ok) {
            auth_hs_device_part(&hkey, reply->id, sizeof(reply->id), sg->host_commitment[i], reply->hash_rdev[i]);
            auth_hs_public(&hkey, reply->hash_pubkey[i]);
        }
        SENSITIVE_POP(&hkey);
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
            goto cleanup;
        }
    }
    const size_t buf_len = 512 + (size_t)sg->count * 128 + (size_t)(reply->has_key_set ? reply->n : 0) * 100;
    buf = JADE_MALLOC(buf_len);
    jade_process_reply_to_message_result(&process->ctx, buf, buf_len, reply, authority_commit_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    GET_MSG_PARAMS(process);
    if (!sg->multi) {
        if (!rpc_get_n_bytes("ae_host_entropy", &params, AUTH_ENTROPY_LEN, host_entropy[0])) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
            goto cleanup;
        }
    } else {
        CborValue arr, item;
        size_t len = 0;
        bool ok = rpc_get_array("ae_host_entropies", &params, &arr, &len) && len == sg->count
            && cbor_value_enter_container(&arr, &item) == CborNoError;
        for (size_t i = 0; ok && i < len; ++i) {
            size_t n = AUTH_ENTROPY_LEN;
            ok = cbor_value_is_byte_string(&item) && cbor_value_get_string_length(&item, &n) == CborNoError
                && n == AUTH_ENTROPY_LEN
                && cbor_value_copy_byte_string(&item, host_entropy[i], &n, &item) == CborNoError
                && n == AUTH_ENTROPY_LEN;
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropies");
            goto cleanup;
        }
    }
    sreply = JADE_CALLOC(1, sizeof(*sreply));
    sreply->count = sg->count;
    sreply->multi = sg->multi;
    for (size_t i = 0; i < sg->count; ++i) {
        if (!authority_sign(sg->slots[i], sg->old[i], wallet, context, context_len, reply->id, sg->host_commitment[i],
                host_entropy[i], sreply->signature[i])) {
            // Almost always a host error (entropy not matching its commitment);
            // the device's own checks on the signature also end here
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
                "Entropy does not match commitment, or signature check failed");
            goto cleanup;
        }
    }
    hsig = JADE_MALLOC(AUTH_HS_SIG_LEN);
    if (sg->count == 1) {
        // The one signature is made before the reply, so that a failure is an answer to this message
        if (!hash_sign_one(sg, wallet, context, context_len, reply, host_entropy[0], 0, hsig)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Hash signature check failed");
            goto cleanup;
        }
#ifdef CONFIG_HAS_CAMERA
        if (process->ctx.source == SOURCE_QR && !sg->multi) {
            // Over QR the whole hash signature is in this reply, so it is one animated code
            // rather than a round trip for each part (the exchange ends here)
            const size_t qr_buf_len = AUTH_HS_SIG_LEN + 256;
            uint8_t* const qr_buf = JADE_MALLOC_PREFER_SPIRAM(qr_buf_len);
            sreply->hash_signature = hsig;
            jade_process_reply_to_message_result(&process->ctx, qr_buf, qr_buf_len, sreply, authority_signature_reply);
            free(qr_buf);
            JADE_LOGI("Success");
            goto cleanup;
        }
#endif
    }
    jade_process_reply_to_message_result(&process->ctx, buf, buf_len, sreply, authority_signature_reply);

    for (size_t signer = 0; signer < sg->count; ++signer) {
        for (size_t part = 0; part < HASH_SIG_PARTS; ++part) {
            jade_process_load_in_message_from(process, source);
            if (!IS_CURRENT_MESSAGE(process, "authority_hash_signature")) {
                jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_hash_signature'");
                goto cleanup;
            }
            GET_MSG_PARAMS(process);
            uint32_t asked = UINT32_MAX, which = 0;
            if (!rpc_get_uint32("part", &params, &asked) || asked != part
                || (sg->multi && (!rpc_get_uint32("signer", &params, &which) || which != signer))) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Parts are sent in order");
                goto cleanup;
            }
            if (part == 0 && sg->count > 1
                && !hash_sign_one(sg, wallet, context, context_len, reply, host_entropy[signer], signer, hsig)) {
                jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Hash signature check failed");
                goto cleanup;
            }
            const size_t off = part * HASH_SIG_PART_LEN;
            const size_t len = (AUTH_HS_SIG_LEN - off < HASH_SIG_PART_LEN) ? AUTH_HS_SIG_LEN - off : HASH_SIG_PART_LEN;
            jade_process_reply_to_message_bytes(&process->ctx, hsig + off, len);
        }
    }
    JADE_LOGI("Success");

cleanup:
    free(hsig);
    free(buf);
    free(sreply);
    SENSITIVE_POP(host_entropy);
}

void authority_sign_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* message = NULL;
    commit_reply_t* reply = NULL;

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
        // The device composes these itself, from its own keys (authority_signup, _chain, _contact, _swap)
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Message is a protocol statement: use its own request");
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    authority_message_hash(context, context_len, message, message_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SIGN,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .message = message,
        .message_len = message_len,
        .hash = reply->id };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(message);
    free(reply);
    return;
}

void authority_replace_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    commit_reply_t* reply = NULL;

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
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    // The device derives the new everyday key itself: the host cannot name a key of its choosing
    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_everyday = true;
    if (!authority_everyday_pubkey(wallet, generation, context, context_len, reply->everyday_pubkey)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_replace_hash(context, context_len, generation, reply->everyday_pubkey, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_REPLACE,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply->id };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(reply);
    return;
}

// An account at a recognizer: the statement names the key set (every seed's owner key pair and the
// threshold), and the everyday key, all the device's own for (wallet, generation, context), so the host cannot
// name keys of its choosing
void authority_signup_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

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
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }
    for (uint8_t i = 0; i < sg.count; ++i) {
        if (sg.old[i]) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "A sign-up uses current seeds only");
            goto cleanup;
        }
    }
    if (sg.n > 1 && !sg.multi) {
        // The host needs every slot's keys for the key set, and they come in the list shape only
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Use ae_host_commitments");
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_everyday = true;
    reply->has_key_set = sg.n > 1;
    reply->n = sg.n;
    reply->threshold = sg.m;
    display_processing_message_activity();
    bool ok = authority_everyday_pubkey(wallet, generation, context, context_len, reply->everyday_pubkey);
    for (uint8_t slot = 1; ok && slot <= sg.n; ++slot) {
        ok = authority_owner_slot_keys(
            slot, false, wallet, context, context_len, reply->all_pubkey[slot - 1], reply->all_hash_pubkey[slot - 1]);
    }
    uint8_t key_set[AUTH_HASH_LEN];
    if (ok) {
        authority_key_set_hash(sg.m, sg.n, reply->all_pubkey, reply->all_hash_pubkey, key_set);
        memcpy(reply->key_set, key_set, sizeof(key_set));
    }
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = ok ? auth_signup_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, key_set,
                                          reply->everyday_pubkey, generation, challenge)
                                    : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SIGNUP,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .challenge = challenge };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// A sign-in chain: the device derives the chain from the everyday key it holds (which the host also
// holds) and signs the anchor it computed, so the host's statement cannot name another one
void authority_chain_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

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
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_anchor = true;
    display_processing_message_activity();
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len
        = authority_chain_anchor(wallet, generation, context, context_len, series, length, reply->anchor)
        ? auth_chain_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, generation, series, reply->anchor, length)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive chain");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_CHAIN,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .series = series,
        .length = length };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// The contact address: shown as an address and a number; "none" removes it
void authority_contact_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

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
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = auth_contact_statement(
        statement, AUTH_MESSAGE_MAX_LEN + 1, remove ? NULL : address, address_len, sequence);
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid contact");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_CONTACT,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .sequence = sequence,
        .address = remove ? NULL : address,
        .address_len = remove ? 0 : address_len };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// A seed replaced: the statement puts the keys of the seed the device now holds in the slot in place of
// the old ones, signed by m seeds.  The device derives the keys itself, so the host cannot name keys of its
// choosing.
void authority_swap_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_swap");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, sequence;
    uint8_t slot;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    if (!rpc_has_field_data("slot", &params)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid slot");
        goto cleanup;
    }
    if (!get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_slot_keys = true;
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len
        = authority_owner_slot_keys(slot, false, wallet, context, context_len, reply->slot_pubkey, reply->slot_hash_pubkey)
        ? auth_swap_statement(
              statement, AUTH_MESSAGE_MAX_LEN + 1, slot, reply->slot_pubkey, reply->slot_hash_pubkey, sequence)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SWAP,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .sequence = sequence,
        .slot = slot };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}
#endif // AMALGAMATED_BUILD
