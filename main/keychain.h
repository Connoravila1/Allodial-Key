#ifndef KEYCHAIN_H_
#define KEYCHAIN_H_

#include "jade_assert.h"
#include "utils/network.h"

#include <stdbool.h>
#include <wally_bip32.h>
#include <wally_crypto.h>

#define PASSPHRASE_MAX_LEN 100

// NOTE: Jade only supports the bip39 English wordlist,
// with a 12 or 24 word mnemonic phrase.
#define MNEMONIC_MAXWORDS 24

// The longest valid words in the English wordlist are 8 characters.
#define MNEMONIC_MAX_WORD_LEN 8

// Size of a buffer for holding a mnemonic phrase.
// 24 8-character words + 23 spaces + NUL = 216 bytes
#define MNEMONIC_BUFLEN 216

typedef struct {
    uint8_t seed[BIP32_ENTROPY_LEN_512];
    struct ext_key xpriv;
    size_t seed_len;
} keychain_t;

typedef enum { PASSPHRASE_NEVER, PASSPHRASE_ONCE, PASSPHRASE_ALWAYS } passphrase_freq_t;
typedef enum { PASSPHRASE_WORDLIST, PASSPHRASE_FREETEXT } passphrase_type_t;

void keychain_init_cache(void);
void keychain_set(const keychain_t* src, uint8_t userdata, bool temporary);
void keychain_clear(void);

const keychain_t* keychain_get(void);
bool keychain_requires_passphrase(void);

// key flags
void keychain_set_passphrase_frequency(passphrase_freq_t freq);
passphrase_freq_t keychain_get_passphrase_freq();
void keychain_set_passphrase_type(passphrase_type_t type);
passphrase_type_t keychain_get_passphrase_type();
void keychain_persist_key_flags(void);

void keychain_set_temporary(void);
bool keychain_has_temporary(void);
uint8_t keychain_get_userdata(void);

// Temporarily cache mnemonic entropy (if using passphrase)
void keychain_cache_mnemonic_entropy(const char* mnemonic);

// Clear/set/get/compare the pinned/restricted network type
void keychain_clear_network_type_restriction(void);
void keychain_set_network_type_restriction(const network_type_t network_type);
network_type_t keychain_get_network_type_restriction(void);
bool keychain_is_network_id_consistent(const network_t network_id);
bool keychain_is_network_type_consistent(const network_type_t network_type);

// mnemonic returned should be freed by caller with wally_free_string
void keychain_get_new_mnemonic(char** mnemonic, size_t nwords);

bool keychain_has_pin(void);
uint8_t keychain_pin_attempts_remaining(void);
void keychain_erase_encrypted(void);

void keychain_derive_from_seed(const uint8_t* seed, size_t seed_len, keychain_t* keydata);
WARN_UNUSED_RESULT bool keychain_derive_from_mnemonic(
    const char* mnemonic, const char* passphrase, keychain_t* keydata);
WARN_UNUSED_RESULT bool keychain_complete_derivation_with_passphrase(const char* passphrase);

WARN_UNUSED_RESULT bool keychain_store(const uint8_t* aeskey, size_t aeslen);
WARN_UNUSED_RESULT bool keychain_load(const uint8_t* aeskey, size_t aeslen);
WARN_UNUSED_RESULT bool keychain_reencrypt(
    const uint8_t* curr_aeskey, size_t curr_aeslen, const uint8_t* new_aeskey, size_t new_aeslen);

// The key set (docs/DESIGN.md): n seeds in slots 1 to n and a threshold m, 1 <= m <= n <= 15.  Slot 1 is
// the keychain above (and keeps its passphrase, if any); slots 2 and up are BIP39 seeds, kept in a second
// encrypted blob under the same key, so the one PIN (and the holders' wrapped wallet key) opens all.
// Each slot may also hold an old seed beside its current one: the seed a replacement retired, kept until its
// holder removes it, which signs owner actions only.  Without that blob (one seed, no old seed) the device
// holds one seed, as it always has.  'device_only' is a bit per slot (bit i is slot i + 1): set when the
// person did not write that seed down.
#define KEYCHAIN_SLOTS_MAX 15
#define KEYCHAIN_SLOT_SEED_LEN BIP32_ENTROPY_LEN_512
#define KEYCHAIN_ENTROPY_MAX 32

// One seed of a slot as the device holds it.  'seed' is the 64-byte BIP39 seed (with the passphrase, if one was
// given), or with 'master' the BIP32 master key (private key || chain code) of an old slot 1.  With
// 'entropy_len' the words' entropy is what is stored, and with 'ask' as well the passphrase is asked at every
// unlock (until then 'ready' is false); otherwise the 64 bytes are stored.
typedef struct {
    uint8_t seed[KEYCHAIN_SLOT_SEED_LEN];
    uint8_t entropy[KEYCHAIN_ENTROPY_MAX];
    uint8_t entropy_len;
    bool ask;
    bool master;
    bool ready;
    bool present;
} keychain_seed_t;

uint8_t keychain_slot_count(void); // n, 1 if none set
uint8_t keychain_threshold(void); // m
bool keychain_slot_device_only(uint8_t slot);
bool keychain_slot_has_old(uint8_t slot); // an old seed beside the slot's current one
bool keychain_has_old(void); // some slot has one
// Slots 2 to n from 'seeds' ('extra' = n - 1 of them, 'seed' derived); slot 1 is the current keychain.  Any old
// seeds are dropped.  Memory only until keychain_store_slots.  False (nothing changed) if the counts are out of
// range or two slots hold one key.
WARN_UNUSED_RESULT bool keychain_set_slots(
    uint8_t threshold, uint16_t device_only, const keychain_seed_t* seeds, uint8_t extra);
// An old seed for a slot with none (memory only, as above)
WARN_UNUSED_RESULT bool keychain_set_old(uint8_t slot, const keychain_seed_t* seed);
// The BIP32 master key of the current (or old) seed of a slot (1 to n); caller has pushed 'out'
WARN_UNUSED_RESULT bool keychain_slot_master(uint8_t slot, bool old, struct ext_key* out);
// Persist the key set under 'aeskey' (with the wallet key, the same one keychain_store used); with one seed
// and no old seed this removes the second blob
WARN_UNUSED_RESULT bool keychain_store_slots(const uint8_t* aeskey, size_t aeslen);

// Replace the seed of slot 2 to n by 'seed' (derived, with its entropy if it is asked for): the current one
// becomes the slot's old seed, which must have none.  Stored under 'aeskey'; on any failure memory and storage
// are as they were.  'device_only' says whether the new seed is kept on the device only.
WARN_UNUSED_RESULT bool keychain_replace_slot(
    uint8_t slot, const keychain_seed_t* seed, bool device_only, const uint8_t* aeskey, size_t aeslen);
// Replace slot 1 with 'keydata' (the new seed's master key).  The current seed becomes the old one, from the
// stored blob read under 'aeskey' with no PIN attempt counted.  With 'mnemonic' the new seed is stored as its
// words' entropy, with the passphrase setting 'freq' (never: none, always: asked); without it the keychain
// itself is stored (passphrase kept on the device).  The old seed is stored before the keychain is, so that
// no interruption loses it.  On any failure memory and storage are as they were.
WARN_UNUSED_RESULT bool keychain_replace_first(const keychain_t* keydata, const char* mnemonic, passphrase_freq_t freq,
    bool device_only, uint8_t userdata, const uint8_t* aeskey, size_t aeslen);
// Drop the old seed of a slot, from memory and storage
WARN_UNUSED_RESULT bool keychain_remove_old(uint8_t slot, const uint8_t* aeskey, size_t aeslen);

// Seeds waiting for their passphrase after an unlock: slots 2 to n in order, then the old seeds.  Slot 1's
// own passphrase is the keychain's (keychain_requires_passphrase).
bool keychain_passphrase_wanted(uint8_t* slot, bool* old);
typedef enum { KEYCHAIN_SEED_OK, KEYCHAIN_SEED_FAILED, KEYCHAIN_SEED_SAME } keychain_seed_result_t;
// Derive that seed with the passphrase.  KEYCHAIN_SEED_SAME: it came out as another current seed, and
// it stays waiting (ask again).  As in BIP39 any other passphrase gives some valid seed.
keychain_seed_result_t keychain_slot_passphrase(uint8_t slot, bool old, const char* passphrase);

// The wallet key K: a random 32-byte key the keychain is stored under (see holder.c).
// Each holder keeps K wrapped (AES and hmac, as the keychain blob) under its own key.
// K is held in memory only, from unlock (or PIN set) until the keychain is cleared.
#define KEYCHAIN_WALLET_KEY_LEN 32
void keychain_make_wallet_key(void);
const uint8_t* keychain_get_wallet_key(void); // NULL if none
void keychain_clear_wallet_key(void);
WARN_UNUSED_RESULT bool keychain_wrap_wallet_key(const uint8_t* aeskey, size_t aeslen, uint8_t* wrap, size_t wrap_len);
// Counts a PIN attempt exactly as keychain_load does: a bad hmac costs one of the
// shared attempts and erases everything at the last; success restores the count and sets K.
WARN_UNUSED_RESULT bool keychain_unwrap_wallet_key(
    const uint8_t* aeskey, size_t aeslen, const uint8_t* wrap, size_t wrap_len);

// Memory-only check value of the PIN entered at unlock, to recognise the PIN later
// without any attempt being counted.  Needs K.
void keychain_remember_pin(const uint8_t* pin, size_t pin_len);
bool keychain_pin_matches(const uint8_t* pin, size_t pin_len);
// The same check, counted as an unlock is: an attempt is used before the check, put back
// if the PIN is right, and the last wrong one erases the encrypted keys and the holders
// (and locks the keychain).  For owner actions that ask for the PIN again (adding a holder).
bool keychain_pin_check_counted(const uint8_t* pin, size_t pin_len);

#endif /* KEYCHAIN_H_ */
