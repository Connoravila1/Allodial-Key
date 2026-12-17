#ifndef AMALGAMATED_BUILD
#include "../aes.h"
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
#include <stdio.h>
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

// What we send the host: {name: {id, secret}} for "holder_store" (the new secret),
// or {"holder_get": {ids: [id, ...]}}: the holders it may answer for
typedef struct {
    const char* name;
    const uint8_t* ids; // id(s), packed
    size_t n_ids;
    const uint8_t* secret; // NULL for holder_get
} holder_request_t;

_Static_assert(HOLDER_WRAP_LEN == AES_ENCRYPTED_LEN(KEYCHAIN_WALLET_KEY_LEN) + HMAC_SHA256_LEN, "wrapped key length");

static void add_ids_to_map(CborEncoder* map, const uint8_t* ids, const size_t n_ids)
{
    CborEncoder array;
    CborError cberr = cbor_encode_text_stringz(map, "ids");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(map, &array, n_ids);
    JADE_ASSERT(cberr == CborNoError);
    for (size_t i = 0; i < n_ids; ++i) {
        cberr = cbor_encode_byte_string(&array, ids + i * HOLDER_ID_LEN, HOLDER_ID_LEN);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(map, &array);
    JADE_ASSERT(cberr == CborNoError);
}

void holder_request_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_request_t* const r = (const holder_request_t*)ctx;
    JADE_ASSERT(r->name && r->ids && r->n_ids);

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 1);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(&root, r->name);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder inner;
    cberr = cbor_encoder_create_map(&root, &inner, 1 + (r->secret ? 1 : 0));
    JADE_ASSERT(cberr == CborNoError);
    if (r->secret) {
        JADE_ASSERT(r->n_ids == 1);
        add_bytes_to_map(&inner, "id", r->ids, HOLDER_ID_LEN);
        add_bytes_to_map(&inner, "secret", r->secret, HOLDER_SECRET_LEN);
    } else {
        add_ids_to_map(&inner, r->ids, r->n_ids);
    }
    cberr = cbor_encoder_close_container(&root, &inner);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

// The result of authority_list_holders: {ids: [id, ...]}
typedef struct {
    const uint8_t* ids;
    size_t n_ids;
} holder_ids_t;

void holder_ids_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_ids_t* const r = (const holder_ids_t*)ctx;

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 1);
    JADE_ASSERT(cberr == CborNoError);
    add_ids_to_map(&root, r->ids, r->n_ids);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

static void send_request(
    jade_process_t* process, const char* name, const uint8_t* ids, const size_t n_ids, const uint8_t* secret)
{
    const holder_request_t request = { .name = name, .ids = ids, .n_ids = n_ids, .secret = secret };
    uint8_t buf[192]; // sufficient
    SENSITIVE_PUSH(buf, sizeof(buf));
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &request, holder_request_reply);
    SENSITIVE_POP(buf);
}

// -- the stored records: id || tag || wrapped wallet key, up to HOLDERS_MAX of them

typedef struct {
    uint8_t data[HOLDERS_MAX * HOLDER_RECORD_LEN];
    size_t n;
} holder_records_t;

static bool load_records(holder_records_t* r)
{
    size_t len = 0;
    if (!storage_get_holders(r->data, sizeof(r->data), &len)) {
        r->n = 0;
        return false;
    }
    r->n = len / HOLDER_RECORD_LEN;
    return r->n > 0 && r->n <= HOLDERS_MAX;
}

static bool save_records(const holder_records_t* r)
{
    return r->n > 0 && r->n <= HOLDERS_MAX && storage_set_holders(r->data, r->n * HOLDER_RECORD_LEN);
}

static const uint8_t* record_at(const holder_records_t* r, const size_t i) { return r->data + i * HOLDER_RECORD_LEN; }

// Index of the record with this id, or -1
static int find_record(const holder_records_t* r, const uint8_t* id)
{
    for (size_t i = 0; i < r->n; ++i) {
        if (!sodium_memcmp(record_at(r, i), id, HOLDER_ID_LEN)) {
            return (int)i;
        }
    }
    return -1;
}

// The ids in the records, packed
static void get_ids(const holder_records_t* r, uint8_t* ids)
{
    for (size_t i = 0; i < r->n; ++i) {
        memcpy(ids + i * HOLDER_ID_LEN, record_at(r, i), HOLDER_ID_LEN);
    }
}

size_t holder_count(void)
{
    holder_records_t r;
    return load_records(&r) ? r.n : 0;
}

// tag = tagged_hash("authority/v0/holder/tag", secret)
static void holder_tag(const uint8_t* secret, uint8_t* tag)
{
    JADE_WALLY_VERIFY(
        wally_bip340_tagged_hash(secret, HOLDER_SECRET_LEN, HOLDER_TAG_TAG, tag, HOLDER_TAG_LEN));
}

// aeskey = first 32 bytes of PBKDF2-HMAC-SHA512(pin, tagged_hash("authority/v0/holder/salt", id || secret), 2048)
void holder_derive_aeskey(const uint8_t* pin, const size_t pin_len, const uint8_t* id, const uint8_t* secret,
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

bool holder_make_record(
    const uint8_t* id, const uint8_t* secret, const uint8_t* pin, const size_t pin_len, uint8_t* record)
{
    JADE_ASSERT(id && secret && record);
    uint8_t aeskey[AES_KEY_LEN_256];
    SENSITIVE_PUSH(aeskey, sizeof(aeskey));

    memcpy(record, id, HOLDER_ID_LEN);
    holder_tag(secret, record + HOLDER_ID_LEN);
    holder_derive_aeskey(pin, pin_len, id, secret, aeskey, sizeof(aeskey));
    const bool ok = keychain_wrap_wallet_key(
        aeskey, sizeof(aeskey), record + HOLDER_ID_LEN + HOLDER_TAG_LEN, HOLDER_WRAP_LEN);

    SENSITIVE_POP(aeskey);
    return ok;
}

bool holder_save_only(const uint8_t* record)
{
    holder_records_t r = { .n = 1 };
    memcpy(r.data, record, HOLDER_RECORD_LEN);
    return save_records(&r);
}

bool holder_append(const uint8_t* record)
{
    holder_records_t r;
    if (!load_records(&r) || r.n >= HOLDERS_MAX || find_record(&r, record) >= 0) {
        return false;
    }
    memcpy(r.data + r.n * HOLDER_RECORD_LEN, record, HOLDER_RECORD_LEN);
    ++r.n;
    return save_records(&r);
}

// Wait for the host's 'authority_holder' message, from the source that started the exchange: a
// message from another source is refused and the wait goes on.  False (and, unless the host
// cancelled, the message rejected) if anything else arrives from this source.
static bool await_holder_message(jade_process_t* process, CborValue* params)
{
    jade_process_load_in_message_from(process, process->ctx.source);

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

bool holder_new(jade_process_t* process, uint8_t* id, uint8_t* secret)
{
    JADE_ASSERT(process);
    JADE_ASSERT(id && secret);

    JADE_LOGI("Making new holder");
    get_random(secret, HOLDER_SECRET_LEN);
    get_random(id, HOLDER_ID_LEN);

    // Hand the secret to the host; nothing is recorded by the caller until it confirms
    // it has stored it (else the wallet could be locked behind a secret nobody has)
    send_request(process, "holder_store", id, 1, secret);

    CborValue params;
    if (!await_holder_message(process, &params)) {
        return false;
    }
    if (!id_matches(&params, id) || !rpc_get_bool_or("stored", &params, false)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret not confirmed stored");
        await_error_2("Computer did not", "confirm the secret");
        return false;
    }
    return true;
}

bool holder_get(jade_process_t* process, const uint8_t* pin, const size_t pin_len, holder_unlock_t* out)
{
    JADE_ASSERT(process);
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(out);
    JADE_ASSERT(IS_CURRENT_MESSAGE(process, "auth_user"));

    JADE_LOGI("Fetching holder secret");

    holder_records_t records;
    if (!load_records(&records)) {
        JADE_LOGE("No holder recorded");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        await_error_2("No holder recorded", "- restore from seed");
        return false;
    }
    uint8_t ids[HOLDERS_MAX * HOLDER_ID_LEN];
    get_ids(&records, ids);
    send_request(process, "holder_get", ids, records.n, NULL);

    CborValue params;
    if (!await_holder_message(process, &params)) {
        return false;
    }

    // A wrong or malicious computer must not be able to burn the user's PIN attempts:
    // everything is checked here, and the keychain (which counts attempts) is not
    // touched unless the id is one recorded and the secret is the one recorded for it.
    bool ok = false;
    const uint8_t* id = NULL;
    size_t id_len = 0;
    rpc_get_bytes_ptr("id", &params, &id, &id_len);
    const int idx = (id && id_len == HOLDER_ID_LEN) ? find_record(&records, id) : -1;
    const uint8_t* secret = NULL;
    size_t secret_len = 0;
    rpc_get_bytes_ptr("secret", &params, &secret, &secret_len);
    uint8_t check[HOLDER_TAG_LEN] = { 0 };
    if (secret && secret_len == HOLDER_SECRET_LEN) {
        holder_tag(secret, check);
    }
    if (idx < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder id");
    } else if (!secret || secret_len != HOLDER_SECRET_LEN) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret must be 32 bytes");
    } else if (sodium_memcmp(check, record_at(&records, idx) + HOLDER_ID_LEN, sizeof(check))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder secret");
    } else {
        memcpy(out->id, id, HOLDER_ID_LEN);
        memcpy(out->secret, secret, HOLDER_SECRET_LEN);
        memcpy(out->wrap, record_at(&records, idx) + HOLDER_ID_LEN + HOLDER_TAG_LEN, HOLDER_WRAP_LEN);
        holder_derive_aeskey(pin, pin_len, id, secret, out->aeskey, sizeof(out->aeskey));
        ok = true;
    }
    if (!ok) {
        await_error_2("Computer's secret", "not accepted");
    }
    return ok;
}

void authority_list_holders_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_list_holders");

    holder_records_t records;
    if (!load_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        return;
    }
    uint8_t ids[HOLDERS_MAX * HOLDER_ID_LEN];
    get_ids(&records, ids);
    const holder_ids_t reply = { .ids = ids, .n_ids = records.n };
    uint8_t buf[128]; // sufficient
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, holder_ids_reply);
}

void authority_remove_holder_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_remove_holder");
    GET_MSG_PARAMS(process);

    uint8_t id[HOLDER_ID_LEN];
    if (!rpc_get_n_bytes("id", &params, sizeof(id), id)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid holder id");
        goto cleanup;
    }
    holder_records_t records;
    if (!load_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        goto cleanup;
    }
    const int idx = find_record(&records, id);
    if (idx < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unknown holder");
        goto cleanup;
    }
    if (records.n == 1) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Cannot remove the last holder");
        await_error_2("Cannot remove", "the last holder");
        goto cleanup;
    }

    char idhex[2 * 4 + 1]; // enough of the id to tell holders apart
    for (size_t i = 0; i < 4; ++i) {
        snprintf(idhex + 2 * i, 3, "%02x", id[i]);
    }
    const char* question[] = { "Remove this holder?", idhex };
    if (!await_yesno_activity("Remove holder", question, 2, true)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to remove the holder");
        goto cleanup;
    }

    // Close up the list over the removed record
    memmove(records.data + idx * HOLDER_RECORD_LEN, records.data + (idx + 1) * HOLDER_RECORD_LEN,
        (records.n - idx - 1) * HOLDER_RECORD_LEN);
    --records.n;
    if (!save_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist holders");
        await_error("Failed to persist holders");
        goto cleanup;
    }
    jade_process_reply_to_message_ok(process);

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD
