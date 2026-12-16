#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../random.h"
#include "../sensitive.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"

#include <cbor.h>
#include <sodium/utils.h>
#include <string.h>
#include <wally_crypto.h>

#include "holder.h"
#include "process_utils.h"

#define HOLDER_TAG_TAG "authority/v0/holder/tag"
#define HOLDER_TAG_SALT "authority/v0/holder/salt"

// Stretching rounds for the final key.  The strength is in the secret (256
// random bits), not here: this only slows a PIN search for someone holding
// both the computer's secret and the device.
#define HOLDER_PBKDF2_ROUNDS 2048

// What we send the host: {name: {id, secret?}}, where name is "holder_store"
// (with the new secret) or "holder_get" (id only)
typedef struct {
    const char* name;
    const uint8_t* id;
    const uint8_t* secret; // NULL for holder_get
} holder_request_t;

void holder_request_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_request_t* const r = (const holder_request_t*)ctx;
    JADE_ASSERT(r->name && r->id);

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 1);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(&root, r->name);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder inner;
    cberr = cbor_encoder_create_map(&root, &inner, r->secret ? 2 : 1);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&inner, "id", r->id, HOLDER_ID_LEN);
    if (r->secret) {
        add_bytes_to_map(&inner, "secret", r->secret, HOLDER_SECRET_LEN);
    }
    cberr = cbor_encoder_close_container(&root, &inner);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

static void send_request(jade_process_t* process, const char* name, const uint8_t* id, const uint8_t* secret)
{
    const holder_request_t request = { .name = name, .id = id, .secret = secret };
    uint8_t buf[192]; // sufficient
    SENSITIVE_PUSH(buf, sizeof(buf));
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &request, holder_request_reply);
    SENSITIVE_POP(buf);
}

// tag = tagged_hash("authority/v0/holder/tag", secret)
static void holder_tag(const uint8_t* secret, uint8_t* tag)
{
    JADE_WALLY_VERIFY(
        wally_bip340_tagged_hash(secret, HOLDER_SECRET_LEN, HOLDER_TAG_TAG, tag, HOLDER_TAG_LEN));
}

// aeskey = first 32 bytes of PBKDF2-HMAC-SHA512(pin, tagged_hash("authority/v0/holder/salt", id || secret), 2048)
static void derive_aeskey(const uint8_t* pin, const size_t pin_len, const uint8_t* id, const uint8_t* secret,
    uint8_t* aeskey, const size_t aes_len)
{
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(aeskey && aes_len == AES_KEY_LEN_256);

    uint8_t idsecret[HOLDER_ID_LEN + HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(idsecret, sizeof(idsecret));
    uint8_t salt[SHA256_LEN];
    SENSITIVE_PUSH(salt, sizeof(salt));
    uint8_t derived[PBKDF2_HMAC_SHA512_LEN];
    SENSITIVE_PUSH(derived, sizeof(derived));

    memcpy(idsecret, id, HOLDER_ID_LEN);
    memcpy(idsecret + HOLDER_ID_LEN, secret, HOLDER_SECRET_LEN);
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(idsecret, sizeof(idsecret), HOLDER_TAG_SALT, salt, sizeof(salt)));
    JADE_WALLY_VERIFY(wally_pbkdf2_hmac_sha512(
        pin, pin_len, salt, sizeof(salt), 0, HOLDER_PBKDF2_ROUNDS, derived, sizeof(derived)));
    memcpy(aeskey, derived, aes_len);

    SENSITIVE_POP(derived);
    SENSITIVE_POP(salt);
    SENSITIVE_POP(idsecret);
}

// Wait for the host's 'authority_holder' message.  False (and, unless the host
// cancelled, the message rejected) if anything else arrives.
static bool await_holder_message(jade_process_t* process, CborValue* params)
{
    jade_process_load_in_message(process, true);

    if (IS_CURRENT_MESSAGE(process, "cancel")) {
        return false; // silent
    }
    if (!IS_CURRENT_MESSAGE(process, "authority_holder")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_holder'");
        return false;
    }
    const CborError cberr = cbor_value_map_find_value(&process->ctx.value, CBOR_RPC_TAG_PARAMS, params);
    if (cberr != CborNoError || !cbor_value_is_valid(params) || cbor_value_get_type(params) == CborInvalidType
        || !cbor_value_is_map(params)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expecting parameters map");
        return false;
    }
    return true;
}

// The id in the message must be the one we sent
static bool id_matches(const CborValue* params, const uint8_t* id)
{
    const uint8_t* got = NULL;
    size_t got_len = 0;
    rpc_get_bytes_ptr("id", params, &got, &got_len);
    return got && got_len == HOLDER_ID_LEN && !sodium_memcmp(got, id, HOLDER_ID_LEN);
}

bool holder_set(
    jade_process_t* process, const uint8_t* pin, const size_t pin_len, uint8_t* aeskey, const size_t aes_len)
{
    JADE_ASSERT(process);
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(aeskey && aes_len == AES_KEY_LEN_256);
    JADE_ASSERT(IS_CURRENT_MESSAGE(process, "auth_user"));

    bool ok = false;
    uint8_t secret[HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(secret, sizeof(secret));
    uint8_t id[HOLDER_ID_LEN];
    uint8_t record[HOLDER_RECORD_LEN]; // id || tag

    JADE_LOGI("Setting new holder");
    get_random(secret, sizeof(secret));
    get_random(id, sizeof(id));

    // Hand the secret to the host; nothing is recorded here until it confirms
    // it has stored it (else the wallet could be locked behind a secret nobody has)
    send_request(process, "holder_store", id, secret);

    CborValue params;
    if (!await_holder_message(process, &params)) {
        goto cleanup;
    }
    if (!id_matches(&params, id) || !rpc_get_bool_or("stored", &params, false)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret not confirmed stored");
        await_error_2("Computer did not", "confirm the secret");
        goto cleanup;
    }

    memcpy(record, id, sizeof(id));
    holder_tag(secret, record + HOLDER_ID_LEN);
    if (!storage_set_holder(record, sizeof(record))) {
        JADE_LOGE("Failed to persist holder");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist holder");
        await_error("Failed to persist holder");
        goto cleanup;
    }

    derive_aeskey(pin, pin_len, id, secret, aeskey, aes_len);
    ok = true;

cleanup:
    SENSITIVE_POP(secret);
    return ok;
}

bool holder_get(
    jade_process_t* process, const uint8_t* pin, const size_t pin_len, uint8_t* aeskey, const size_t aes_len)
{
    JADE_ASSERT(process);
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(aeskey && aes_len == AES_KEY_LEN_256);
    JADE_ASSERT(IS_CURRENT_MESSAGE(process, "auth_user"));

    JADE_LOGI("Fetching holder secret");

    uint8_t record[HOLDER_RECORD_LEN]; // id || tag
    if (!storage_get_holder(record, sizeof(record))) {
        JADE_LOGE("No holder recorded");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        await_error_2("No holder recorded", "- restore from seed");
        return false;
    }
    const uint8_t* const id = record;
    const uint8_t* const tag = record + HOLDER_ID_LEN;

    send_request(process, "holder_get", id, NULL);

    CborValue params;
    if (!await_holder_message(process, &params)) {
        return false;
    }

    // A wrong or malicious computer must not be able to burn the user's PIN attempts:
    // everything is checked here, and the keychain (which counts attempts) is not
    // touched unless the secret is the one recorded.
    bool ok = false;
    const uint8_t* secret = NULL;
    size_t secret_len = 0;
    uint8_t check[HOLDER_TAG_LEN] = { 0 };
    rpc_get_bytes_ptr("secret", &params, &secret, &secret_len);
    if (secret && secret_len == HOLDER_SECRET_LEN) {
        holder_tag(secret, check);
    }
    if (!id_matches(&params, id)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder id");
    } else if (!secret || secret_len != HOLDER_SECRET_LEN) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret must be 32 bytes");
    } else if (sodium_memcmp(check, tag, sizeof(check))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder secret");
    } else {
        derive_aeskey(pin, pin_len, id, secret, aeskey, aes_len);
        ok = true;
    }
    if (!ok) {
        await_error_2("Computer's secret", "not accepted");
    }
    return ok;
}
#endif // AMALGAMATED_BUILD
