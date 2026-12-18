#ifndef AUTHORITY_H_
#define AUTHORITY_H_

// The key tree (docs/DESIGN.md): plain BIP32 from the seed's master key,
// under purpose P = 75698983, and anti-exfil signing with owner keys.
//
//   m/P'/w'/0'                    owner branch of wallet w: its xpub is the watch-only key
//   m/P'/w'/0'/c0/c1/c2/c3        owner key for context c (non-hardened)
//   m/P'/w'/1'/g'                 everyday branch, generation g (given to a computer)
//   m/P'/w'/1'/g'/c0'/c1'/c2'/c3' everyday key for context c
//   m/P'/w'/2'                    reserved: quantum switch pool
//
//   ci = be32(h[4i..4i+3]) & 0x7fffffff, h = tagged_hash("authority/v0/context", context)
//
// No private key on or under the owner branch ever leaves the device: with
// the watch-only key it would give away the whole branch (BIP32).

#include "authority_hashsig.h"
#include "authority_message.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_PURPOSE 75698983u
#define AUTH_BRANCH_OWNER 0u
#define AUTH_BRANCH_EVERYDAY 1u
#define AUTH_BRANCH_HASH 2u // owner hash keys: m/P'/w'/2'/c0'/c1'/c2'/c3'

// Domain-separation strings.  Changing any of these changes every key and
// signature: they carry a version so a later format can live beside this one.
#define AUTH_TAG_CONTEXT "authority/v0/context"
#define AUTH_TAG_MESSAGE "authority/v0/message"
#define AUTH_TAG_REPLACE "authority/v0/replace"
#define AUTH_TAG_CHAIN_SEED "authority/v0/chain/seed"
#define AUTH_TAG_CHAIN "authority/v0/chain"
#define AUTH_TAG_KEYSET "authority/v0/keyset"
#define AUTH_TAG_EVERYDAY_MULTI "authority/v0/everyday-multi"
// Anti-exfil tags: BIP340 part of the Avila Labs anti-exfil standard (0.21.0)
#define AUTH_TAG_S2C_DATA "s2c/schnorr/data"
#define AUTH_TAG_S2C_POINT "s2c/schnorr/point"
#define AUTH_TAG_S2C_NONCE "s2c/schnorr/nonce"

#define AUTH_OWNER_PATH_LEN 7
#define AUTH_EVERYDAY_PATH_LEN 8
#define AUTH_HASH_PATH_LEN 7
#define AUTH_PUBKEY_LEN 32
#define AUTH_SIG_LEN 64
#define AUTH_HASH_LEN 32
#define AUTH_COMMITMENT_LEN 32
#define AUTH_ENTROPY_LEN 32
#define AUTH_SIGNER_COMMITMENT_LEN 33
#define AUTH_CHAIN_CODE_LEN 32
#define AUTH_EC_PUBKEY_LEN 33
#define AUTH_PRIVKEY_LEN 32

// The four context words
void authority_context_words(const char* context, size_t context_len, uint32_t words[4]);

// tagged_hash("authority/v0/message", len(context) || context || message)
void authority_message_hash(
    const char* context, size_t context_len, const char* message, size_t message_len, uint8_t hash[AUTH_HASH_LEN]);

// tagged_hash("authority/v0/replace", len(context) || context || be32(generation) || everyday_pubkey)
void authority_replace_hash(const char* context, size_t context_len, uint32_t generation,
    const uint8_t everyday_pubkey[AUTH_PUBKEY_LEN], uint8_t hash[AUTH_HASH_LEN]);

// The anchor of a sign-in chain (docs/PROTOCOL.md, section 6), from the
// everyday key for (wallet, generation, context), which stays on the device:
//   x_0 = TH("authority/v0/chain/seed", k || be32(series))
//   x_i = TH("authority/v0/chain", be32(i) || x_(i-1)),  anchor = x_length
// length is 1 to AUTH_CHAIN_LENGTH_MAX.
bool authority_chain_anchor(uint32_t wallet, uint32_t generation, const char* context, size_t context_len,
    uint32_t series, uint32_t length, uint8_t anchor[AUTH_HASH_LEN]);

// Keys (all need an unlocked keychain).  The device holds a key set of n seeds, in slots 1 to n (keychain.h):
// owner keys, the watch-only key and the everyday branches are per slot (1 to n); the everyday key for a
// context is one key from all the seeds: with one seed its own key, with more
// TH("authority/v0/everyday-multi", k_1 || ... || k_n) mod the curve order.  Owner keys (and only they) can
// come from the slot's old seed instead of its current one: 'old' says which, always given explicitly.
bool authority_owner_pubkey(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN]);
bool authority_everyday_pubkey(
    uint32_t wallet, uint32_t generation, const char* context, size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN]);
bool authority_watchonly(uint8_t slot,
    uint32_t wallet, uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t pubkey[AUTH_EC_PUBKEY_LEN]);
bool authority_everyday_branch(uint8_t slot,
    uint32_t wallet, uint32_t generation, uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t privkey[AUTH_PRIVKEY_LEN]);

// Anti-exfil step 1, with the owner key for (wallet, context): commit to the
// nonce, given the host's commitment H(entropy)
bool authority_signer_commit(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN]);

// Anti-exfil step 2: sign, given the host entropy (checked against the commitment)
bool authority_sign(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, const uint8_t hash[AUTH_HASH_LEN],
    const uint8_t host_commitment[AUTH_COMMITMENT_LEN], const uint8_t host_entropy[AUTH_ENTROPY_LEN],
    uint8_t sig[AUTH_SIG_LEN]);

// The owner's hash-based key for (wallet, context): the quantum path.
// Caller must SENSITIVE_PUSH the key.
bool authority_owner_hashkey(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, auth_hs_key_t* key);


// The slot's owner key pair for (wallet, context): the curve key and the public hash-based key
bool authority_owner_slot_keys(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len,
    uint8_t pubkey[AUTH_PUBKEY_LEN], uint8_t hash_pubkey[AUTH_HS_PK_LEN]);

// The key set of an account (docs/PROTOCOL.md): TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ...)
void authority_key_set_hash(uint8_t threshold, uint8_t n, const uint8_t pubkeys[][AUTH_PUBKEY_LEN],
    const uint8_t hash_pubkeys[][AUTH_HS_PK_LEN], uint8_t out[AUTH_HASH_LEN]);

#endif /* AUTHORITY_H_ */
