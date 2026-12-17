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
