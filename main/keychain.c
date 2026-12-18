#ifndef AMALGAMATED_BUILD
#include "keychain.h"
#include "aes.h"
#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "random.h"
#include "sensitive.h"
#include "storage.h"
#include "utils/malloc_ext.h"
#include "utils/network.h"

#include <sodium/crypto_verify_32.h>
#include <sodium/utils.h>
#include <string.h>
#include <wally_bip39.h>

// Size of the serialized keydata_t - just the ext-key
#define SERIALIZED_KEY_LEN BIP32_SERIALIZED_LEN

// Encrypted length plus hmac (input length given)
#define ENCRYPTED_DATA_LEN(len) (AES_ENCRYPTED_LEN(len) + HMAC_SHA256_LEN)

// Internal variables - the single/global keychain data
static keychain_t* keychain_data = NULL;
static network_type_t network_type_restriction = NETWORK_TYPE_NONE;
static bool has_encrypted_blob = false;
static uint8_t keychain_userdata = 0;
static bool keychain_temporary = false;

// The wallet key, and the check value of the PIN that unlocked it (memory only)
#define PIN_CHECK_TAG "authority/v0/holder/pincheck"
static uint8_t wallet_key[KEYCHAIN_WALLET_KEY_LEN];
static bool has_wallet_key = false;
static uint8_t pin_check[SHA256_LEN];
static bool has_pin_check = false;

// If using a passphrase we may need to cache the mnemonic entropy
// while the passphrase is entered and the wallet master key derived.
static uint8_t mnemonic_entropy[BIP39_ENTROPY_LEN_256]; // Maximum supported entropy is 24 words
static size_t mnemonic_entropy_len = 0;

// Cached key flags
static uint8_t key_flags = 0;

// The key set beyond slot 1 (see keychain.h): the current seeds of slots 2 to n, the old seed of each slot
// that has one, the threshold, and the device-only bits
typedef struct {
    keychain_seed_t cur[KEYCHAIN_SLOTS_MAX - 1];
    keychain_seed_t old[KEYCHAIN_SLOTS_MAX];
    uint8_t n;
    uint8_t m;
    uint16_t device_only;
} slots_t;
static slots_t kset = { .n = 1, .m = 1 };

// Seeds blob, cleartext.  Version 1 (a board before old seeds): version, n, m, device-only bits (u16 little
// endian), then the n - 1 seeds of slots 2 up, 64 bytes each.  Version 2: version, n, m, device-only bits (u16),
// the number of records, then the records: slot, flags, kind, length, bytes.  A record is a current seed (slots
// 2 to n, one each) or an old one (at most one per slot).
#define SLOTS_BLOB_V1 1
#define SLOTS_BLOB_V2 2
#define SLOTS_BLOB_HEADER_LEN_V1 5
#define SLOTS_BLOB_HEADER_LEN 6
#define SLOT_FLAG_OLD 1
#define SLOT_FLAG_ASK 2
#define SLOT_KIND_ENTROPY 1 // BIP39 entropy, 16 or 32 bytes: the passphrase is asked for (flag) or empty
#define SLOT_KIND_SEED 2 // the 64-byte BIP39 seed
#define SLOT_KIND_MASTER 3 // 64 bytes: private key || chain code of the BIP32 master (an old slot 1 only)
#define SLOT_RECORD_HEADER_LEN 4
#define SLOT_RECORDS_MAX (2 * KEYCHAIN_SLOTS_MAX - 1)
#define SLOTS_BLOB_MAX_LEN                                                                                             \
    (SLOTS_BLOB_HEADER_LEN + SLOT_RECORDS_MAX * (SLOT_RECORD_HEADER_LEN + KEYCHAIN_SLOT_SEED_LEN))

static void clear_keychain(void);
static void clear_slots(void);

void keychain_set(const keychain_t* src, const uint8_t userdata, const bool temporary)
{
    JADE_ASSERT(src);

    // We will hold any loaded keychain here - saves malloc'ing a struct which
    // can fragment DRAM (as will be persistent once allocated).
    static keychain_t internal_keychain = { 0 };

    // Copy-from-self is no-op for keys (but we may override 'userdata' below)
    if (src != keychain_data) {
        clear_keychain(); // (the wallet key is kept: it is what loaded this keychain)
        keychain_data = &internal_keychain;
        memcpy(keychain_data, src, sizeof(keychain_t));
    }

    // Clear any mnemonic entropy we may have been holding
    JADE_WALLY_VERIFY(wally_bzero(mnemonic_entropy, sizeof(mnemonic_entropy)));
    mnemonic_entropy_len = 0;

    // Reload key flags
    key_flags = storage_get_key_flags();

    // Hold the associated userdata
    keychain_userdata = userdata;

    // Store whether this is intended to be a temporary keychain
    keychain_temporary = temporary;
}

void keychain_clear(void)
{
    clear_keychain();
    clear_slots();
    keychain_clear_wallet_key();
}

static void clear_slots(void)
{
    JADE_WALLY_VERIFY(wally_bzero(&kset, sizeof(kset)));
    kset.n = 1;
    kset.m = 1;
}

static void clear_keychain(void)
{
    if (keychain_data) {
        JADE_WALLY_VERIFY(wally_bzero(keychain_data, sizeof(keychain_t)));
        keychain_data = NULL;
        // A keychain that replaces another is a new wallet.  (Slots loaded before a passphrase
        // completes the keychain are kept: keychain_data is not set then.)
        clear_slots();
    }

    // Clear any mnemonic entropy we may have been holding
    JADE_WALLY_VERIFY(wally_bzero(mnemonic_entropy, sizeof(mnemonic_entropy)));
    mnemonic_entropy_len = 0;

    // Reload key flags
    key_flags = storage_get_key_flags();

    keychain_userdata = 0;
    keychain_temporary = false;
}

const keychain_t* keychain_get(void) { return keychain_data; }

bool keychain_requires_passphrase(void)
{
    // We require a passphrase when we have mnemonic entropy but no key data as yet
    // ie. the final wallet derivation step has yet to occur.
    // (This may be an explicitly user-provided phrase, or may be the default/blank phrase)
    return !keychain_data && mnemonic_entropy_len;
}

void keychain_set_passphrase_frequency(const passphrase_freq_t freq)
{
    switch (freq) {
    case PASSPHRASE_NEVER:
        key_flags |= KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE;
        key_flags &= ~KEY_FLAGS_USER_TO_ENTER_PASSPHRASE;
        break;
    case PASSPHRASE_ALWAYS:
        key_flags &= ~KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE;
        key_flags |= KEY_FLAGS_USER_TO_ENTER_PASSPHRASE;
        break;
    case PASSPHRASE_ONCE:
        // Set both 'auto default' and 'user to set' to imply
        // 'user to enter just this once, but usually auto-default'
        key_flags |= KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE;
        key_flags |= KEY_FLAGS_USER_TO_ENTER_PASSPHRASE;
        break;
    default:
        JADE_LOGE("Unexpected passphrase frequency flag ignored: %u", freq);
    }
}

passphrase_freq_t keychain_get_passphrase_freq(void)
{
    // NOTE: Both flags set implies 'once only'
    return (key_flags & KEY_FLAGS_USER_TO_ENTER_PASSPHRASE)
        ? ((key_flags & KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE) ? PASSPHRASE_ONCE : PASSPHRASE_ALWAYS)
        : PASSPHRASE_NEVER;
}

void keychain_set_passphrase_type(const passphrase_type_t type)
{
    if (type == PASSPHRASE_WORDLIST) {
        key_flags |= KEY_FLAGS_WORDLIST_PASSPHRASE;
    } else {
        key_flags &= ~KEY_FLAGS_WORDLIST_PASSPHRASE;
    }
}

passphrase_type_t keychain_get_passphrase_type(void)
{
    return (key_flags & KEY_FLAGS_WORDLIST_PASSPHRASE) ? PASSPHRASE_WORDLIST : PASSPHRASE_FREETEXT;
}

void keychain_persist_key_flags(void)
{
    // If both the 'auto-default (ie. empty) passphrase' flag and the 'ask user for passphrase'
    // flags are set, then we ask the user for a passphrase *just for the
    // current session/next-login*.
    // ie. We cache the 'user to enter passphrase' flag in memory, but we persist the
    // 'auto-apply empty passphrase' flag into flash nvs.
    // NOTE: the flags use is a bit clumsy because of the way they evolved over time, and we
    // always want to maintain backward-compatibility with the previous meanings of these flags.
    if ((key_flags & KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE) && (key_flags & KEY_FLAGS_USER_TO_ENTER_PASSPHRASE)) {
        storage_set_key_flags(key_flags & ~KEY_FLAGS_USER_TO_ENTER_PASSPHRASE);
    } else {
        storage_set_key_flags(key_flags);
    }
}

// Only for use under specific circumstances during wallet setup, when the initialisation is
// started as standard/pin-protected, but the user then wants to flip to temporary-wallet only.
void keychain_set_temporary(void)
{
    // This combination should only occur when part way through initial setup
    JADE_ASSERT(keychain_data);
    JADE_ASSERT(mnemonic_entropy_len);
    JADE_ASSERT(!keychain_temporary);
    JADE_ASSERT(!keychain_has_pin());
    keychain_temporary = true;
}

bool keychain_has_temporary(void)
{
    JADE_ASSERT(!keychain_temporary || keychain_data);
    return keychain_temporary;
}

uint8_t keychain_get_userdata(void) { return keychain_userdata; }

// Cache/clear mnemonic entropy (if using passphrase)
void keychain_cache_mnemonic_entropy(const char* mnemonic)
{
    JADE_ASSERT(mnemonic);
    JADE_ASSERT(!keychain_temporary);
    JADE_ASSERT(!mnemonic_entropy_len);

    JADE_WALLY_VERIFY(
        bip39_mnemonic_to_bytes(NULL, mnemonic, mnemonic_entropy, sizeof(mnemonic_entropy), &mnemonic_entropy_len));

    // Only 12 or 24 word mnemonics are supported
    JADE_ASSERT(mnemonic_entropy_len == BIP39_ENTROPY_LEN_128 || mnemonic_entropy_len == BIP39_ENTROPY_LEN_256);
}

// Clear the network type restriction
void keychain_clear_network_type_restriction(void)
{
    JADE_LOGI("Clearing network type restriction");
    // If we are not currently working with temporary keys, clear the keys from storage
    if (!keychain_has_temporary()) {
        storage_set_network_type_restriction(NETWORK_TYPE_NONE);
    }
    network_type_restriction = NETWORK_TYPE_NONE;
}

// Set the network type restriction (must currently be 'none', or same as passed).
void keychain_set_network_type_restriction(const network_type_t network_type)
{
    JADE_ASSERT(keychain_is_network_type_consistent(network_type));

    if (network_type_restriction == NETWORK_TYPE_NONE) {
        JADE_LOGI("Restricting to network type: %s", network_type == NETWORK_TYPE_TEST ? "TEST" : "MAIN");

        // If we have a persisted wallet, and we are not currently working with temporary keys
        // then persist the network type to the storage (as it applies to the stored wallet)
        if (keychain_has_pin() && !keychain_has_temporary()) {
            storage_set_network_type_restriction(network_type);
        }

        // If we have keys loaded in memory, set the in-memory value also
        if (keychain_data) {
            network_type_restriction = network_type;
        }
    }
}

// Get the current network type restriction
network_type_t keychain_get_network_type_restriction(void) { return network_type_restriction; }

// Compare pinned/restricted network type and the type of the network passed
bool keychain_is_network_type_consistent(const network_type_t network_type)
{
    return network_type_restriction == NETWORK_TYPE_NONE || network_type == network_type_restriction;
}

bool keychain_is_network_id_consistent(const network_t network_id)
{
    const network_type_t network_type = network_to_type(network_id);
    return keychain_is_network_type_consistent(network_type);
}

void keychain_get_new_mnemonic(char** mnemonic, const size_t nwords)
{
    JADE_INIT_OUT_PPTR(mnemonic);

    // Support 12-word and 24-word mnemonics only
    JADE_ASSERT(nwords == 12 || nwords == 24);

    // Large enough for 12 and 24 word mnemonic
    uint8_t entropy[BIP39_ENTROPY_LEN_256];
    SENSITIVE_PUSH(entropy, sizeof(entropy));

    const size_t entropy_len = nwords == 12 ? BIP39_ENTROPY_LEN_128 : BIP39_ENTROPY_LEN_256;
    get_random(entropy, entropy_len);
    const int wret = bip39_mnemonic_from_bytes(NULL, entropy, entropy_len, mnemonic);
    SENSITIVE_POP(entropy);
    JADE_WALLY_VERIFY(wret);
    JADE_WALLY_VERIFY(bip39_mnemonic_validate(NULL, *mnemonic));
}

// Derive master key from given seed
void keychain_derive_from_seed(const uint8_t* seed, const size_t seed_len, keychain_t* keydata)
{
    JADE_ASSERT(seed);
    JADE_ASSERT(seed_len);
    JADE_ASSERT(keydata);
    JADE_ASSERT(seed_len <= sizeof(keydata->seed));

    // Cache the seed
    memcpy(keydata->seed, seed, seed_len);
    keydata->seed_len = seed_len;

    // Use mainnet version by default
    JADE_WALLY_VERIFY(bip32_key_from_seed(seed, seed_len, BIP32_VER_MAIN_PRIVATE, 0, &keydata->xpriv));

}

// Derive master key from mnemonic if passed a valid mnemonic
bool keychain_derive_from_mnemonic(const char* mnemonic, const char* passphrase, keychain_t* keydata)
{
    // NOTE: passphrase is optional, but if passed must fit the size limit
    if (!mnemonic || !keydata) {
        return false;
    }
    if (passphrase) {
        const size_t passphrase_len = strnlen(passphrase, PASSPHRASE_MAX_LEN + 1);
        if (passphrase_len > PASSPHRASE_MAX_LEN) {
            JADE_LOGE("Passphrase too long");
            return false;
        }
    }

    // Mnemonic must be valid
    if (bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK) {
        JADE_LOGE("Invalid mnemonic");
        return false;
    }

    uint8_t seed[BIP32_ENTROPY_LEN_512];
    SENSITIVE_PUSH(seed, sizeof(seed));

    size_t written = 0;
    JADE_WALLY_VERIFY(bip39_mnemonic_to_seed(mnemonic, passphrase, seed, sizeof(seed), &written));
    JADE_ASSERT_MSG(written == sizeof(seed), "Unexpected seed length: %u", written);

    keychain_derive_from_seed(seed, sizeof(seed), keydata);

    SENSITIVE_POP(seed);
    return true;
}

// Derive keys from cached mnemonic and passed passphrase
bool keychain_complete_derivation_with_passphrase(const char* passphrase)
{
    if (!passphrase || !keychain_requires_passphrase()) {
        return false;
    }

    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));

    // Convert entropy bytes to mnemonic string
    bool ret = false;
    char* mnemonic = NULL;
    if (bip39_mnemonic_from_bytes(NULL, mnemonic_entropy, mnemonic_entropy_len, &mnemonic) != WALLY_OK) {
        JADE_LOGE("Failed to convert entropy bytes to mnemonic string");
        goto cleanup;
    }
    JADE_ASSERT(mnemonic);

    SENSITIVE_PUSH(mnemonic, strlen(mnemonic));
    ret = keychain_derive_from_mnemonic(mnemonic, passphrase, &keydata);
    SENSITIVE_POP(mnemonic);
    JADE_WALLY_VERIFY(wally_free_string(mnemonic));

    if (ret) {
        keychain_set(&keydata, 0, false);
    }

cleanup:
    SENSITIVE_POP(&keydata);
    return ret;
}

static void serialize(uint8_t* serialized, const size_t serialized_len, const keychain_t* keydata)
{
    JADE_ASSERT(serialized);
    JADE_ASSERT(serialized_len == SERIALIZED_KEY_LEN);
    JADE_ASSERT(keydata);

    // ext-key
    JADE_WALLY_VERIFY(bip32_key_serialize(&keydata->xpriv, BIP32_FLAG_KEY_PRIVATE, serialized, BIP32_SERIALIZED_LEN));
}

static void unserialize(const uint8_t* decrypted, const size_t decrypted_len, keychain_t* keydata)
{
    JADE_ASSERT(decrypted);
    JADE_ASSERT(decrypted_len == SERIALIZED_KEY_LEN);
    JADE_ASSERT(keydata);

    // ext-key
    JADE_WALLY_VERIFY(bip32_key_unserialize(decrypted, BIP32_SERIALIZED_LEN, &keydata->xpriv));
}

// AES encrypt passed bytes with passed key (uses new random iv).  Also appends HMAC of the encrypted bytes.
static bool get_encrypted_blob(const uint8_t* aeskey, const size_t aeslen, const uint8_t* bytes, const size_t bytes_len,
    uint8_t* output, const size_t output_len)
{
    JADE_ASSERT(aeskey);
    JADE_ASSERT(aeslen);
    JADE_ASSERT(bytes);
    JADE_ASSERT(bytes_len);
    JADE_ASSERT(output);
    JADE_ASSERT(output_len == AES_ENCRYPTED_LEN(bytes_len) + HMAC_SHA256_LEN); // hmac appended

    // 1. Encrypt the passed data into the start of the buffer
    if (!aes_encrypt_bytes(aeskey, aeslen, bytes, bytes_len, output, output_len - HMAC_SHA256_LEN)) {
        JADE_LOGW("Failed to encrypt wallet!");
        return false;
    }

    // 2. Write the hmac into the buffer after the encrypted data
    JADE_WALLY_VERIFY(wally_hmac_sha256(
        aeskey, aeslen, output, output_len - HMAC_SHA256_LEN, output + output_len - HMAC_SHA256_LEN, HMAC_SHA256_LEN));

    return true;
}

static bool get_decrypted_payload(const uint8_t* aeskey, const size_t aeslen, const uint8_t* bytes,
    const size_t bytes_len, uint8_t* output, const size_t output_len, size_t* written)
{
    JADE_ASSERT(aeskey);
    JADE_ASSERT(aeslen);
    JADE_ASSERT(bytes);
    JADE_ASSERT(bytes_len > HMAC_SHA256_LEN); // hmac appended
    JADE_ASSERT(output);
    JADE_ASSERT(output_len);
    JADE_INIT_OUT_SIZE(written);

    // 1. Verify HMAC at the tail of the input buffer
    uint8_t hmac_calculated[HMAC_SHA256_LEN];
    JADE_WALLY_VERIFY(wally_hmac_sha256(
        aeskey, aeslen, bytes, bytes_len - HMAC_SHA256_LEN, hmac_calculated, sizeof(hmac_calculated)));
    if (crypto_verify_32(hmac_calculated, bytes + bytes_len - HMAC_SHA256_LEN) != 0) {
        JADE_LOGW("hmac mismatch (bad pin)");
        return false;
    }

    // 2. Decrypt bytes at front of buffer
    if (!aes_decrypt_bytes(aeskey, aeslen, bytes, bytes_len - HMAC_SHA256_LEN, output, output_len, written)) {
        JADE_LOGW("Failed to decrypt wallet!");
        return false;
    }

    return true;
}

static bool keychain_encrypt_and_save_blob(
    const uint8_t* aeskey, const size_t aeslen, const uint8_t* cleartext_blob, const size_t blob_len)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256) {
        return false;
    }
    if (!cleartext_blob || blob_len > SERIALIZED_KEY_LEN) {
        // Invalid cleartext blob
        return false;
    }

    // This buffer is sized for deserialising the extended key structure
    // If instead we are storing mnemonic entropy, the buffer is of ample size.
    uint8_t encrypted[ENCRYPTED_DATA_LEN(SERIALIZED_KEY_LEN)];

    // 1. Get as encrypted blob
    const size_t encrypted_data_len = ENCRYPTED_DATA_LEN(blob_len);
    if (!get_encrypted_blob(aeskey, aeslen, cleartext_blob, blob_len, encrypted, encrypted_data_len)) {
        JADE_LOGE("Failed to encrypt key data");
        return false;
    }

    // 2. Push into flash storage
    if (!storage_set_encrypted_blob(encrypted, encrypted_data_len)) {
        JADE_LOGE("Failed to store encrypted key data");
        return false;
    }

    return true;
}

static bool keychain_load_and_decrypt_blob(
    const uint8_t* aeskey, const size_t aeslen, uint8_t* cleartext_blob, const size_t blob_len, size_t* written)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !cleartext_blob || blob_len < AES_PADDED_LEN(SERIALIZED_KEY_LEN)
        || !written) {
        return false;
    }
    if (!keychain_has_pin() || !storage_decrement_counter()) {
        // No valid keychain data in storage to load
        return false;
    }

    // This buffer is sized for deserialising the extended key structure
    // If instead we are storing mnemonic entropy, the buffer is of ample size.
    uint8_t encrypted[ENCRYPTED_DATA_LEN(SERIALIZED_KEY_LEN)];

    // 1. Load from flash storage
    size_t encrypted_data_len = 0;
    if (!storage_get_encrypted_blob(encrypted, sizeof(encrypted), &encrypted_data_len)) {
        JADE_LOGE("Failed to load encrypted blob from storage - ensuring fully erased");
        storage_erase_encrypted_blob();
        has_encrypted_blob = false;
        return false;
    }

    // 2. Get decrypted payload from the encrypted blob
    if (!get_decrypted_payload(aeskey, aeslen, encrypted, encrypted_data_len, cleartext_blob, blob_len, written)) {
        JADE_LOGW("Failed to decrypt key data (bad pin)");
        if (keychain_pin_attempts_remaining() == 0) {
            JADE_LOGW("Multiple failures to decrypt key data - erasing encrypted keys");
            keychain_erase_encrypted();
        }
        return false;
    }

    // 3. Decrypt succeed so pin ok - reset counter
    // (Ignore failure as it can't make things worse)
    storage_restore_counter();

    return true;
}

uint8_t keychain_slot_count(void) { return kset.n; }
uint8_t keychain_threshold(void) { return kset.m; }
bool keychain_slot_device_only(const uint8_t slot) { return slot >= 1 && slot <= kset.n && (kset.device_only >> (slot - 1)) & 1; }
bool keychain_slot_has_old(const uint8_t slot) { return slot >= 1 && slot <= kset.n && kset.old[slot - 1].present; }

bool keychain_has_old(void)
{
    for (uint8_t slot = 1; slot <= kset.n; ++slot) {
        if (kset.old[slot - 1].present) {
            return true;
        }
    }
    return false;
}

// BIP39 seed of the words of 'entropy' with a passphrase (NULL: none)
static bool entropy_to_seed(const uint8_t* entropy, const size_t len, const char* passphrase, uint8_t* seed)
{
    char* words = NULL;
    size_t written = 0;
    if (bip39_mnemonic_from_bytes(NULL, entropy, len, &words) != WALLY_OK) {
        return false;
    }
    SENSITIVE_PUSH(words, strlen(words));
    const bool ok = bip39_mnemonic_to_seed(words, passphrase, seed, KEYCHAIN_SLOT_SEED_LEN, &written) == WALLY_OK
        && written == KEYCHAIN_SLOT_SEED_LEN;
    SENSITIVE_POP(words);
    JADE_WALLY_VERIFY(wally_free_string(words));
    return ok;
}

// The seed of an entropy record that is stored with the empty passphrase is derived when first needed
static bool ensure_ready(keychain_seed_t* s)
{
    if (!s->ready && s->entropy_len && !s->ask) {
        s->ready = entropy_to_seed(s->entropy, s->entropy_len, NULL, s->seed);
    }
    return s->ready;
}

// The master key of a seed: from a master record, else from the BIP39 seed
static bool seed_master(keychain_seed_t* s, struct ext_key* out)
{
    if (!ensure_ready(s)) {
        return false;
    }
    if (!s->master) {
        return bip32_key_from_seed(s->seed, KEYCHAIN_SLOT_SEED_LEN, BIP32_VER_MAIN_PRIVATE, 0, out) == WALLY_OK;
    }
    // version, depth 0, no parent, child 0, chain code, 0 || private key
    uint8_t ser[BIP32_SERIALIZED_LEN] = { 0x04, 0x88, 0xAD, 0xE4 };
    memcpy(ser + 13, s->seed + 32, 32);
    memcpy(ser + 46, s->seed, 32);
    const bool ok = bip32_key_unserialize(ser, sizeof(ser), out) == WALLY_OK;
    JADE_WALLY_VERIFY(wally_bzero(ser, sizeof(ser)));
    return ok;
}

bool keychain_slot_master(const uint8_t slot, const bool old, struct ext_key* out)
{
    JADE_ASSERT(out);
    if (slot < 1 || slot > kset.n || !keychain_data) {
        return false;
    }
    if (!old && slot == 1) {
        memcpy(out, &keychain_data->xpriv, sizeof(*out));
        return true;
    }
    keychain_seed_t* const s = old ? &kset.old[slot - 1] : &kset.cur[slot - 2];
    return s->present && seed_master(s, out);
}

// No two current seeds may hold one key: it would count as two signers and be one.  'cur' are 'count' seeds
// of slots 2 up (or some of them), compared with each other and with slot 1, the keychain, if there is one.
static bool current_distinct(const keychain_seed_t* cur, const uint8_t count)
{
    uint8_t priv[KEYCHAIN_SLOTS_MAX][32];
    uint8_t have = 0;
    SENSITIVE_PUSH(priv, sizeof(priv));
    struct ext_key k;
    SENSITIVE_PUSH(&k, sizeof(k));
    if (keychain_data) {
        memcpy(priv[have++], keychain_data->xpriv.priv_key + 1, 32);
    }
    bool ok = true;
    for (uint8_t i = 0; ok && i < count; ++i) {
        keychain_seed_t tmp = cur[i];
        SENSITIVE_PUSH(&tmp, sizeof(tmp));
        ok = seed_master(&tmp, &k);
        SENSITIVE_POP(&tmp);
        if (ok) {
            memcpy(priv[have], k.priv_key + 1, 32);
            for (uint8_t j = 0; ok && j < have; ++j) {
                ok = memcmp(priv[have], priv[j], 32) != 0;
            }
            ++have;
        }
    }
    SENSITIVE_POP(&k);
    SENSITIVE_POP(priv);
    return ok;
}

bool keychain_set_slots(
    const uint8_t threshold, const uint16_t device_only, const keychain_seed_t* seeds, const uint8_t extra)
{
    if (!keychain_data || extra >= KEYCHAIN_SLOTS_MAX || threshold < 1 || threshold > extra + 1
        || (extra && !seeds) || (device_only >> (extra + 1))) {
        return false;
    }
    for (uint8_t i = 0; i < extra; ++i) {
        if (!seeds[i].ready || seeds[i].master) {
            return false;
        }
    }
    if (!current_distinct(seeds, extra)) {
        return false;
    }
    clear_slots();
    for (uint8_t i = 0; i < extra; ++i) {
        kset.cur[i] = seeds[i];
        kset.cur[i].present = true;
    }
    kset.n = extra + 1;
    kset.m = threshold;
    kset.device_only = device_only;
    return true;
}

bool keychain_set_old(const uint8_t slot, const keychain_seed_t* seed)
{
    if (!seed || !keychain_data || slot < 1 || slot > kset.n || kset.old[slot - 1].present || !seed->ready) {
        return false;
    }
    kset.old[slot - 1] = *seed;
    kset.old[slot - 1].present = true;
    return true;
}

// A copy of the key set, to put back if a change cannot be saved
static slots_t* slots_snapshot(void)
{
    slots_t* const snap = JADE_MALLOC(sizeof(slots_t));
    memcpy(snap, &kset, sizeof(kset));
    return snap;
}

static void slots_discard(slots_t* snap)
{
    JADE_WALLY_VERIFY(wally_bzero(snap, sizeof(*snap)));
    free(snap);
}

// Serialize the key set (version 2) into 'out' (SLOTS_BLOB_MAX_LEN bytes), returning its length
static size_t serialize_slots(uint8_t* out)
{
    size_t len = SLOTS_BLOB_HEADER_LEN;
    uint8_t count = 0;
    for (uint8_t i = 0; i < 2 * kset.n - 1; ++i) {
        // the current seeds of slots 2 up, then the old ones of slots 1 up
        const bool old = i >= kset.n - 1;
        const uint8_t slot = old ? i - (kset.n - 1) + 1 : i + 2;
        const keychain_seed_t* const s = old ? &kset.old[slot - 1] : &kset.cur[slot - 2];
        if (!s->present) {
            continue;
        }
        const uint8_t kind = s->entropy_len ? SLOT_KIND_ENTROPY : (s->master ? SLOT_KIND_MASTER : SLOT_KIND_SEED);
        const uint8_t* const bytes = s->entropy_len ? s->entropy : s->seed;
        const uint8_t blen = s->entropy_len ? s->entropy_len : KEYCHAIN_SLOT_SEED_LEN;
        out[len++] = slot;
        out[len++] = (uint8_t)((old ? SLOT_FLAG_OLD : 0) | (s->ask ? SLOT_FLAG_ASK : 0));
        out[len++] = kind;
        out[len++] = blen;
        memcpy(out + len, bytes, blen);
        len += blen;
        ++count;
    }
    out[0] = SLOTS_BLOB_V2;
    out[1] = kset.n;
    out[2] = kset.m;
    out[3] = (uint8_t)(kset.device_only & 0xff);
    out[4] = (uint8_t)(kset.device_only >> 8);
    out[5] = count;
    return len;
}

// Encrypt and save the seeds blob, or remove it when there is one seed and no old seed
static bool keychain_encrypt_and_save_slots(const uint8_t* aeskey, const size_t aeslen)
{
    bool any_old = false;
    for (uint8_t i = 0; i < kset.n; ++i) {
        any_old = any_old || kset.old[i].present;
    }
    if (kset.n == 1 && !any_old) {
        storage_erase_seeds_blob();
        return true;
    }
    uint8_t* const clear = JADE_MALLOC(SLOTS_BLOB_MAX_LEN);
    SENSITIVE_PUSH(clear, SLOTS_BLOB_MAX_LEN);
    const size_t clear_len = serialize_slots(clear);
    const size_t enc_len = ENCRYPTED_DATA_LEN(clear_len);
    uint8_t* const enc = JADE_MALLOC(enc_len);
    const bool ok = get_encrypted_blob(aeskey, aeslen, clear, clear_len, enc, enc_len)
        && storage_set_seeds_blob(enc, enc_len);
    SENSITIVE_POP(clear);
    free(clear);
    free(enc);
    return ok;
}

bool keychain_store_slots(const uint8_t* aeskey, const size_t aeslen)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !keychain_data) {
        return false;
    }
    return keychain_encrypt_and_save_slots(aeskey, aeslen);
}

// Read the seeds blob (if there is one) and decrypt it into 'clear'.  'present' says whether one was stored;
// false is returned if one is stored but cannot be opened with the key.
static bool keychain_read_slots_blob(const uint8_t* aeskey, const size_t aeslen, uint8_t* clear,
    const size_t clear_max, size_t* clear_len, bool* present)
{
    const size_t enc_max = ENCRYPTED_DATA_LEN(SLOTS_BLOB_MAX_LEN);
    uint8_t* const enc = JADE_MALLOC(enc_max);
    size_t enc_len = 0;
    *present = storage_get_seeds_blob(enc, enc_max, &enc_len);
    bool ok = true;
    if (*present) {
        ok = enc_len > HMAC_SHA256_LEN && get_decrypted_payload(aeskey, aeslen, enc, enc_len, clear, clear_max, clear_len);
    }
    free(enc);
    return ok;
}

// Parse a cleartext seeds blob of either version into 'out', strictly: false for anything but exactly what
// serialize_slots makes (or a version 1 blob)
static bool parse_slots(const uint8_t* clear, const size_t clear_len, slots_t* out)
{
    if (clear_len < SLOTS_BLOB_HEADER_LEN_V1 || (clear[0] != SLOTS_BLOB_V1 && clear[0] != SLOTS_BLOB_V2)) {
        return false;
    }
    const bool v2 = clear[0] == SLOTS_BLOB_V2;
    const uint8_t n = clear[1], m = clear[2];
    const uint16_t flags = (uint16_t)(clear[3] | (clear[4] << 8));
    if (n < 1 || n > KEYCHAIN_SLOTS_MAX || m < 1 || m > n || (flags >> n) || (!v2 && n < 2)) {
        return false;
    }
    out->n = n;
    out->m = m;
    out->device_only = flags;
    if (!v2) {
        if (clear_len != SLOTS_BLOB_HEADER_LEN_V1 + (size_t)(n - 1) * KEYCHAIN_SLOT_SEED_LEN) {
            return false;
        }
        for (uint8_t i = 0; i + 1 < n; ++i) {
            keychain_seed_t* const s = &out->cur[i];
            memcpy(s->seed, clear + SLOTS_BLOB_HEADER_LEN_V1 + (size_t)i * KEYCHAIN_SLOT_SEED_LEN, KEYCHAIN_SLOT_SEED_LEN);
            s->ready = s->present = true;
        }
        return true;
    }
    if (clear_len < SLOTS_BLOB_HEADER_LEN || clear[5] > SLOT_RECORDS_MAX || (n == 1 && !clear[5])) {
        return false;
    }
    size_t pos = SLOTS_BLOB_HEADER_LEN;
    for (uint8_t r = 0; r < clear[5]; ++r) {
        if (pos + SLOT_RECORD_HEADER_LEN > clear_len) {
            return false;
        }
        const uint8_t slot = clear[pos], fl = clear[pos + 1], kind = clear[pos + 2], len = clear[pos + 3];
        const uint8_t* const bytes = clear + pos + SLOT_RECORD_HEADER_LEN;
        pos += SLOT_RECORD_HEADER_LEN + len;
        const bool old = fl & SLOT_FLAG_OLD, ask = fl & SLOT_FLAG_ASK;
        if (pos > clear_len || slot < 1 || slot > n || (fl & ~(SLOT_FLAG_OLD | SLOT_FLAG_ASK)) || (!old && slot == 1)) {
            return false;
        }
        const bool entropy = kind == SLOT_KIND_ENTROPY, master = kind == SLOT_KIND_MASTER;
        const bool good = entropy ? (len == BIP39_ENTROPY_LEN_128 || len == BIP39_ENTROPY_LEN_256)
                                  : (len == KEYCHAIN_SLOT_SEED_LEN && !ask
                                        && (kind == SLOT_KIND_SEED || (master && old && slot == 1)));
        if (!good) {
            return false;
        }
        keychain_seed_t* const s = old ? &out->old[slot - 1] : &out->cur[slot - 2];
        if (s->present) {
            return false; // twice
        }
        s->present = true;
        s->ask = ask;
        s->master = master;
        s->ready = !entropy;
        if (entropy) {
            s->entropy_len = len;
            memcpy(s->entropy, bytes, len);
        } else {
            memcpy(s->seed, bytes, len);
        }
    }
    for (uint8_t slot = 2; slot <= n; ++slot) {
        if (!out->cur[slot - 2].present) {
            return false;
        }
    }
    return pos == clear_len;
}

// Parse a cleartext seeds blob into the key set (memory)
static bool keychain_load_slots(const uint8_t* clear, const size_t clear_len)
{
    slots_t* const parsed = JADE_CALLOC(1, sizeof(slots_t));
    const bool ok = parse_slots(clear, clear_len, parsed);
    if (ok) {
        clear_slots();
        memcpy(&kset, parsed, sizeof(kset));
    }
    slots_discard(parsed);
    return ok;
}

// The current seed of slot 1 as an old seed, from the blob it was stored in (opened with the wallet key, so no
// PIN attempt is counted).  What it is decided from facts: stored as entropy, the empty passphrase gives the
// keychain loaded now -> no passphrase to ask; any other -> the passphrase is asked at unlock; stored as the
// keychain itself (passphrase kept on the device) -> the master key.
static bool retire_first(const uint8_t* aeskey, const size_t aeslen, keychain_seed_t* out)
{
    uint8_t enc[ENCRYPTED_DATA_LEN(SERIALIZED_KEY_LEN)];
    uint8_t clear[AES_PADDED_LEN(SERIALIZED_KEY_LEN)];
    size_t enc_len = 0, len = 0;
    SENSITIVE_PUSH(clear, sizeof(clear));
    bool ok = keychain_data && storage_get_encrypted_blob(enc, sizeof(enc), &enc_len) && enc_len > HMAC_SHA256_LEN
        && get_decrypted_payload(aeskey, aeslen, enc, enc_len, clear, sizeof(clear), &len);
    memset(out, 0, sizeof(*out));
    out->present = out->ready = true;
    if (ok && (len == BIP39_ENTROPY_LEN_128 || len == BIP39_ENTROPY_LEN_256)) {
        uint8_t seed[KEYCHAIN_SLOT_SEED_LEN];
        struct ext_key master;
        SENSITIVE_PUSH(seed, sizeof(seed));
        SENSITIVE_PUSH(&master, sizeof(master));
        ok = keychain_data->seed_len == KEYCHAIN_SLOT_SEED_LEN && entropy_to_seed(clear, len, NULL, seed)
            && bip32_key_from_seed(seed, sizeof(seed), BIP32_VER_MAIN_PRIVATE, 0, &master) == WALLY_OK;
        if (ok) {
            out->entropy_len = (uint8_t)len;
            memcpy(out->entropy, clear, len);
            memcpy(out->seed, keychain_data->seed, KEYCHAIN_SLOT_SEED_LEN);
            out->ask = memcmp(master.priv_key, keychain_data->xpriv.priv_key, sizeof(master.priv_key)) != 0;
        }
        SENSITIVE_POP(&master);
        SENSITIVE_POP(seed);
    } else if (ok && len == SERIALIZED_KEY_LEN) {
        out->master = true;
        memcpy(out->seed, keychain_data->xpriv.priv_key + 1, 32);
        memcpy(out->seed + 32, keychain_data->xpriv.chain_code, 32);
    } else {
        ok = false;
    }
    SENSITIVE_POP(clear);
    return ok;
}

// Put a saved state back: memory, and the seeds blob in storage
static void slots_put_back(slots_t* snap, const uint8_t* aeskey, const size_t aeslen)
{
    memcpy(&kset, snap, sizeof(kset));
    if (!keychain_encrypt_and_save_slots(aeskey, aeslen)) {
        JADE_LOGE("Failed to put back the key set in storage");
    }
    slots_discard(snap);
}

bool keychain_replace_slot(const uint8_t slot, const keychain_seed_t* seed, const bool device_only,
    const uint8_t* aeskey, const size_t aeslen)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !keychain_data || keychain_temporary || !seed || !seed->ready
        || seed->master || slot < 2 || slot > kset.n || kset.old[slot - 1].present) {
        return false;
    }
    slots_t* const snap = slots_snapshot();
    keychain_seed_t others[KEYCHAIN_SLOTS_MAX - 1];
    uint8_t count = 0;
    for (uint8_t i = 0; i + 1 < kset.n; ++i) {
        others[count++] = i + 2 == slot ? *seed : kset.cur[i];
    }
    SENSITIVE_PUSH(others, sizeof(others));
    bool ok = current_distinct(others, count);
    SENSITIVE_POP(others);
    if (ok) {
        kset.old[slot - 1] = kset.cur[slot - 2];
        kset.cur[slot - 2] = *seed;
        kset.cur[slot - 2].present = true;
        const uint16_t bit = (uint16_t)(1u << (slot - 1));
        kset.device_only = device_only ? (kset.device_only | bit) : (kset.device_only & ~bit);
        ok = keychain_encrypt_and_save_slots(aeskey, aeslen);
    }
    if (!ok) {
        slots_put_back(snap, aeskey, aeslen);
        return false;
    }
    slots_discard(snap);
    return true;
}

bool keychain_remove_old(const uint8_t slot, const uint8_t* aeskey, const size_t aeslen)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !keychain_data || !keychain_slot_has_old(slot)) {
        return false;
    }
    slots_t* const snap = slots_snapshot();
    JADE_WALLY_VERIFY(wally_bzero(&kset.old[slot - 1], sizeof(kset.old[0])));
    if (!keychain_encrypt_and_save_slots(aeskey, aeslen)) {
        slots_put_back(snap, aeskey, aeslen);
        return false;
    }
    slots_discard(snap);
    return true;
}

bool keychain_passphrase_wanted(uint8_t* slot, bool* old)
{
    JADE_ASSERT(slot && old);
    for (uint8_t i = 0; i < 2 * kset.n - 1; ++i) {
        *old = i >= kset.n - 1;
        *slot = *old ? i - (kset.n - 1) + 1 : i + 2;
        const keychain_seed_t* const s = *old ? &kset.old[*slot - 1] : &kset.cur[*slot - 2];
        if (s->present && s->ask && !s->ready) {
            return true;
        }
    }
    return false;
}

keychain_seed_result_t keychain_slot_passphrase(const uint8_t slot, const bool old, const char* passphrase)
{
    if (!passphrase || strnlen(passphrase, PASSPHRASE_MAX_LEN + 1) > PASSPHRASE_MAX_LEN || slot < 1 || slot > kset.n
        || (!old && slot == 1)) {
        return KEYCHAIN_SEED_FAILED;
    }
    keychain_seed_t* const s = old ? &kset.old[slot - 1] : &kset.cur[slot - 2];
    if (!s->present || !s->ask || s->ready) {
        return KEYCHAIN_SEED_FAILED;
    }
    keychain_seed_t derived = *s;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    keychain_seed_result_t ret = KEYCHAIN_SEED_FAILED;
    if (entropy_to_seed(s->entropy, s->entropy_len, passphrase, derived.seed)) {
        derived.ready = true;
        ret = KEYCHAIN_SEED_OK;
        if (!old) {
            // as at setup: no two current seeds hold one key (the seeds not yet derived are not compared)
            keychain_seed_t others[KEYCHAIN_SLOTS_MAX - 1];
            uint8_t count = 0;
            SENSITIVE_PUSH(others, sizeof(others));
            others[count++] = derived;
            for (uint8_t i = 0; i + 1 < kset.n; ++i) {
                if (i + 2 != slot && kset.cur[i].present && kset.cur[i].ready) {
                    others[count++] = kset.cur[i];
                }
            }
            if (!current_distinct(others, count)) {
                ret = KEYCHAIN_SEED_SAME;
            }
            SENSITIVE_POP(others);
        }
    }
    if (ret == KEYCHAIN_SEED_OK) {
        *s = derived;
    }
    SENSITIVE_POP(&derived);
    return ret;
}

// Store the keychain blob alone: the cached mnemonic entropy if there is some (the wallet is passphrase-protected,
// or has the empty passphrase and derives it at unlock), otherwise the master keychain data (classic)
static bool keychain_store_main(const uint8_t* aeskey, const size_t aeslen)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256) {
        return false;
    }
    if (!keychain_data && !mnemonic_entropy_len) {
        // No keychain data to store
        return false;
    }

    // This buffer is sized for deserialising the extended key structure
    // If instead we are storing mnemonic entropy, the buffer is of ample size.
    uint8_t serialized[SERIALIZED_KEY_LEN];
    SENSITIVE_PUSH(serialized, sizeof(serialized));

    uint8_t* p_serialized_data;
    size_t serialized_data_len;

    // 1. Get serialised data to encrypt/persist
    if (mnemonic_entropy_len) {
        // Use mnemonic entropy
        // Only 12 or 24 word mnemonics are supported
        JADE_ASSERT(mnemonic_entropy_len == BIP39_ENTROPY_LEN_128 || mnemonic_entropy_len == BIP39_ENTROPY_LEN_256);
        JADE_ASSERT(mnemonic_entropy_len <= sizeof(mnemonic_entropy));
        JADE_ASSERT(mnemonic_entropy_len < sizeof(serialized));
        p_serialized_data = mnemonic_entropy;
        serialized_data_len = mnemonic_entropy_len;
    } else {
        // Use serialised keychain
        serialize(serialized, sizeof(serialized), keychain_data);
        p_serialized_data = serialized;
        serialized_data_len = sizeof(serialized);
    }

    // 2. Get as encrypted blob and save into storage
    const bool ok = keychain_encrypt_and_save_blob(aeskey, aeslen, p_serialized_data, serialized_data_len);
    SENSITIVE_POP(serialized);
    if (!ok) {
        JADE_LOGE("Failed to encrypt and save key data");
    }
    return ok;
}

bool keychain_store(const uint8_t* aeskey, const size_t aeslen)
{
    if (!keychain_store_main(aeskey, aeslen)) {
        return false;
    }

    // 2b. The other seeds of the key set, if there are any (a lone seed with no old seed removes a stale blob)
    if (!keychain_encrypt_and_save_slots(aeskey, aeslen)) {
        JADE_LOGE("Failed to encrypt and save the key set");
        return false;
    }

    // 3. Clear main/test network restriction and cache that we have encrypted keys
    keychain_clear_network_type_restriction();
    has_encrypted_blob = true;

    return true;
}

bool keychain_replace_first(const keychain_t* keydata, const char* mnemonic, const passphrase_freq_t freq,
    const bool device_only, const uint8_t userdata, const uint8_t* aeskey, const size_t aeslen)
{
    if (!keydata || !aeskey || aeslen != AES_KEY_LEN_256 || !keychain_data || keychain_temporary
        || mnemonic_entropy_len || kset.old[0].present || !keychain_has_pin()) {
        return false;
    }
    slots_t* const snap = slots_snapshot();
    keychain_t* const old_keydata = JADE_MALLOC(sizeof(keychain_t));
    memcpy(old_keydata, keychain_data, sizeof(keychain_t));
    SENSITIVE_PUSH(old_keydata, sizeof(keychain_t));

    // The current seed goes to the old place, and the new keychain takes slot 1 (a new keychain wipes the key
    // set, which is put back around it)
    bool ok = retire_first(aeskey, aeslen, &kset.old[0]);
    if (ok) {
        const uint16_t bit = 1;
        kset.device_only = device_only ? (kset.device_only | bit) : (kset.device_only & ~bit);
        slots_t* const work = slots_snapshot();
        keychain_set(keydata, userdata, false);
        memcpy(&kset, work, sizeof(kset));
        slots_discard(work);
        ok = current_distinct(kset.cur, kset.n - 1);
    }
    // The old seed is saved first: the new keychain is stored after it, and if that is interrupted slot 1's old
    // seed is its current one, which loads and works
    if (ok) {
        ok = keychain_encrypt_and_save_slots(aeskey, aeslen);
    }
    if (ok && mnemonic) {
        keychain_cache_mnemonic_entropy(mnemonic); // what is stored is the words' entropy, as at setup
    }
    ok = ok && keychain_store_main(aeskey, aeslen);
    if (!ok) {
        JADE_LOGE("Failed to replace seed 1");
        keychain_set(old_keydata, userdata, false);
        memcpy(&kset, snap, sizeof(kset));
        if (!keychain_encrypt_and_save_slots(aeskey, aeslen)) {
            JADE_LOGE("Failed to put back the key set in storage");
        }
    } else {
        // The passphrase setting follows the seed: asked for (always) or not
        keychain_set_passphrase_frequency(freq);
        keychain_persist_key_flags();
        keychain_set(keychain_get(), userdata, false); // (drops the cached entropy)
    }
    SENSITIVE_POP(old_keydata);
    free(old_keydata);
    slots_discard(snap);
    return ok;
}

bool keychain_load(const uint8_t* aeskey, const size_t aeslen)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256) {
        return false;
    }
    if (keychain_data || mnemonic_entropy_len) {
        // We already have loaded keychain data - do not overwrite
        return false;
    }
    if (!keychain_has_pin()) {
        // No valid keychain data in storage to load
        return false;
    }

    // This buffer is sized for deserialising the extended key structure
    // If instead we are storing mnemonic entropy, the buffer is of ample size.
    size_t serialized_data_len = 0;
    uint8_t serialized[AES_PADDED_LEN(SERIALIZED_KEY_LEN)];
    SENSITIVE_PUSH(serialized, sizeof(serialized));

    // 1. Load from flash storage and decrypt
    if (!keychain_load_and_decrypt_blob(aeskey, aeslen, serialized, sizeof(serialized), &serialized_data_len)) {
        JADE_LOGE("Failed to load and decrypt blob from storage");
        SENSITIVE_POP(serialized);
        return false;
    }

    // 1b. The other seeds of the key set, if the device has more than one (opened with the same key)
    {
        uint8_t* const sclear = JADE_MALLOC(AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN));
        SENSITIVE_PUSH(sclear, AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN));
        size_t sclear_len = 0;
        bool present = false;
        const bool ok = keychain_read_slots_blob(aeskey, aeslen, sclear, AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN), &sclear_len, &present)
            && (!present || keychain_load_slots(sclear, sclear_len));
        SENSITIVE_POP(sclear);
        free(sclear);
        if (!ok) {
            JADE_LOGE("Failed to load the key set");
            clear_slots();
            SENSITIVE_POP(serialized);
            return false;
        }
        if (!present) {
            clear_slots();
        }
    }

    // 2. Cache mnemonic entropy or deserialise keychain
    if (serialized_data_len == BIP39_ENTROPY_LEN_128 || serialized_data_len == BIP39_ENTROPY_LEN_256) {
        // Write mnemonic entropy - only 12 or 24 word mnemonics are supported
        memcpy(mnemonic_entropy, serialized, serialized_data_len);
        mnemonic_entropy_len = serialized_data_len;
    } else if (serialized_data_len == SERIALIZED_KEY_LEN) {
        // Deserialise keychain
        keychain_t keydata = { 0 };
        SENSITIVE_PUSH(&keydata, sizeof(keydata));
        unserialize(serialized, serialized_data_len, &keydata);
        keychain_set(&keydata, 0, false);
        SENSITIVE_POP(&keydata);
    } else {
        JADE_LOGE("Unexpected length of decrypted serialised data: %u", serialized_data_len);
        SENSITIVE_POP(serialized);
        return false;
    }
    SENSITIVE_POP(serialized);

    return true;
}

bool keychain_reencrypt(
    const uint8_t* curr_aeskey, const size_t curr_aeslen, const uint8_t* new_aeskey, const size_t new_aeslen)
{
    if (!curr_aeskey || curr_aeslen != AES_KEY_LEN_256 || !new_aeskey || new_aeslen != AES_KEY_LEN_256) {
        return false;
    }

    if (!keychain_has_pin()) {
        // No valid keychain data in storage to load
        return false;
    }

    // This buffer is sized for deserialising the extended key structure
    // If instead we are storing mnemonic entropy, the buffer is of ample size.
    uint8_t serialized[AES_PADDED_LEN(SERIALIZED_KEY_LEN)];
    SENSITIVE_PUSH(serialized, sizeof(serialized));
    size_t serialized_data_len = 0;

    // 1. Load from flash storage and decrypt
    if (!keychain_load_and_decrypt_blob(
            curr_aeskey, curr_aeslen, serialized, sizeof(serialized), &serialized_data_len)) {
        JADE_LOGE("Failed to load and decrypt blob from storage");
        SENSITIVE_POP(serialized);
        return false;
    }

    // 1b. The other seeds of the key set, opened with the current key, to go under the new one
    uint8_t* const sclear = JADE_MALLOC(AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN));
    SENSITIVE_PUSH(sclear, AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN));
    size_t sclear_len = 0;
    bool present = false;
    if (!keychain_read_slots_blob(curr_aeskey, curr_aeslen, sclear, AES_PADDED_LEN(SLOTS_BLOB_MAX_LEN), &sclear_len, &present)) {
        JADE_LOGE("Failed to open the key set");
        SENSITIVE_POP(sclear);
        free(sclear);
        SENSITIVE_POP(serialized);
        return false;
    }

    // 3. Re-encrypt blob (new key) and save to flash storage
    // 2. Get as (re-)encrypted blob (new key) and save into storage
    bool saved = keychain_encrypt_and_save_blob(new_aeskey, new_aeslen, serialized, serialized_data_len);
    if (saved && present) {
        const size_t enc_len = ENCRYPTED_DATA_LEN(sclear_len);
        uint8_t* const enc = JADE_MALLOC(enc_len);
        saved = get_encrypted_blob(new_aeskey, new_aeslen, sclear, sclear_len, enc, enc_len)
            && storage_set_seeds_blob(enc, enc_len);
        free(enc);
    }
    SENSITIVE_POP(sclear);
    free(sclear);
    if (!saved) {
        JADE_LOGE("Failed to encrypt and save key data");
        SENSITIVE_POP(serialized);
        return false;
    }
    SENSITIVE_POP(serialized);

    return true;
}

void keychain_make_wallet_key(void)
{
    get_random(wallet_key, sizeof(wallet_key));
    has_wallet_key = true;
    has_pin_check = false;
}

const uint8_t* keychain_get_wallet_key(void) { return has_wallet_key ? wallet_key : NULL; }

void keychain_clear_wallet_key(void)
{
    JADE_WALLY_VERIFY(wally_bzero(wallet_key, sizeof(wallet_key)));
    JADE_WALLY_VERIFY(wally_bzero(pin_check, sizeof(pin_check)));
    has_wallet_key = false;
    has_pin_check = false;
}

bool keychain_wrap_wallet_key(const uint8_t* aeskey, const size_t aeslen, uint8_t* wrap, const size_t wrap_len)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !has_wallet_key || !wrap
        || wrap_len != ENCRYPTED_DATA_LEN(KEYCHAIN_WALLET_KEY_LEN)) {
        return false;
    }
    return get_encrypted_blob(aeskey, aeslen, wallet_key, sizeof(wallet_key), wrap, wrap_len);
}

bool keychain_unwrap_wallet_key(
    const uint8_t* aeskey, const size_t aeslen, const uint8_t* wrap, const size_t wrap_len)
{
    if (!aeskey || aeslen != AES_KEY_LEN_256 || !wrap || wrap_len != ENCRYPTED_DATA_LEN(KEYCHAIN_WALLET_KEY_LEN)) {
        return false;
    }
    if (!keychain_has_pin() || !storage_decrement_counter()) {
        // No valid keychain data in storage to load
        return false;
    }

    // As keychain_load_and_decrypt_blob: the attempt is counted before the check, put back
    // on success, and the last failure erases the encrypted keys (and the holders).
    uint8_t key[AES_PADDED_LEN(KEYCHAIN_WALLET_KEY_LEN)];
    SENSITIVE_PUSH(key, sizeof(key));
    size_t written = 0;
    bool ok = false;
    if (!get_decrypted_payload(aeskey, aeslen, wrap, wrap_len, key, sizeof(key), &written)) {
        JADE_LOGW("Failed to unwrap wallet key (bad pin)");
        if (keychain_pin_attempts_remaining() == 0) {
            JADE_LOGW("Multiple failures to decrypt key data - erasing encrypted keys");
            keychain_erase_encrypted();
        }
    } else if (written != KEYCHAIN_WALLET_KEY_LEN) {
        JADE_LOGE("Unexpected length of wallet key: %u", written);
    } else {
        storage_restore_counter(); // (ignore failure as it can't make things worse)
        memcpy(wallet_key, key, sizeof(wallet_key));
        has_wallet_key = true;
        has_pin_check = false;
        ok = true;
    }
    SENSITIVE_POP(key);
    return ok;
}

// pin_check = tagged_hash("authority/v0/holder/pincheck", K || pin)
static void compute_pin_check(const uint8_t* pin, const size_t pin_len, uint8_t* out)
{
    JADE_ASSERT(has_wallet_key);
    JADE_ASSERT(pin && pin_len > 0 && pin_len <= 16);
    uint8_t buf[KEYCHAIN_WALLET_KEY_LEN + 16];
    SENSITIVE_PUSH(buf, sizeof(buf));
    memcpy(buf, wallet_key, KEYCHAIN_WALLET_KEY_LEN);
    memcpy(buf + KEYCHAIN_WALLET_KEY_LEN, pin, pin_len);
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, KEYCHAIN_WALLET_KEY_LEN + pin_len, PIN_CHECK_TAG, out, SHA256_LEN));
    SENSITIVE_POP(buf);
}

void keychain_remember_pin(const uint8_t* pin, const size_t pin_len)
{
    compute_pin_check(pin, pin_len, pin_check);
    has_pin_check = true;
}

bool keychain_pin_matches(const uint8_t* pin, const size_t pin_len)
{
    if (!has_wallet_key || !has_pin_check) {
        return false;
    }
    uint8_t check[SHA256_LEN];
    SENSITIVE_PUSH(check, sizeof(check));
    compute_pin_check(pin, pin_len, check);
    const bool ok = !sodium_memcmp(check, pin_check, sizeof(check));
    SENSITIVE_POP(check);
    return ok;
}

bool keychain_pin_check_counted(const uint8_t* pin, const size_t pin_len)
{
    if (!has_wallet_key || !has_pin_check || !keychain_has_pin() || !storage_decrement_counter()) {
        return false;
    }
    const bool ok = keychain_pin_matches(pin, pin_len);
    if (ok) {
        storage_restore_counter(); // (ignore failure as it can't make things worse)
    } else if (keychain_pin_attempts_remaining() == 0) {
        JADE_LOGW("Multiple wrong PINs - erasing encrypted keys");
        keychain_erase_encrypted();
        keychain_clear();
    }
    return ok;
}

bool keychain_has_pin(void) { return has_encrypted_blob; }

uint8_t keychain_pin_attempts_remaining(void) { return storage_get_counter(); }

void keychain_erase_encrypted(void)
{
    storage_erase_encrypted_blob();
    clear_slots();
    storage_erase_holders();
    keychain_clear_network_type_restriction();
    has_encrypted_blob = false;
}

void keychain_init_cache(void)
{
    // Cache whether we are restricted to main/test networks and whether we have an encrypted blob
    network_type_restriction = storage_get_network_type_restriction();
    has_encrypted_blob = keychain_pin_attempts_remaining() > 0;

    // Cache the user key/passphrase preferences
    key_flags = storage_get_key_flags();
}
#endif // AMALGAMATED_BUILD
