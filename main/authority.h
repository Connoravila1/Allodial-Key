#ifndef AUTHORITY_H_
#define AUTHORITY_H_

// Authority keys: per-context BIP340 keys on a branch separate from any
// Bitcoin key, and anti-exfil signing of text messages.
// See docs/AUTHORITY.md.

#include "authority_message.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Domain-separation strings.  Changing any of these changes every key and
// signature: they carry a version so a later format can live beside this one.
#define AUTH_ROOT_HMAC_KEY "authority/v0/root"
#define AUTH_TAG_CONTEXT "authority/v0/context"
#define AUTH_TAG_MESSAGE "authority/v0/message"
// Anti-exfil tags: BIP340 part of the Avila Labs anti-exfil standard (0.21.0)
#define AUTH_TAG_S2C_DATA "s2c/schnorr/data"
#define AUTH_TAG_S2C_POINT "s2c/schnorr/point"
#define AUTH_TAG_S2C_NONCE "s2c/schnorr/nonce"

#define AUTH_PATH_LEN 5
#define AUTH_PUBKEY_LEN 32
#define AUTH_SIG_LEN 64
#define AUTH_HASH_LEN 32
#define AUTH_COMMITMENT_LEN 32
#define AUTH_ENTROPY_LEN 32
#define AUTH_SIGNER_COMMITMENT_LEN 33

// The derivation path (all hardened) for a context and key index
void authority_path(const char* context, size_t context_len, uint32_t index, uint32_t path[AUTH_PATH_LEN]);

// The 32-byte hash that is signed:
//   tagged_hash("authority/v0/message", len(context) || context || be32(index) || message)
// (len(context) is one byte; the message runs to the end)
void authority_message_hash(const char* context, size_t context_len, uint32_t index, const char* message,
    size_t message_len, uint8_t hash[AUTH_HASH_LEN]);

// x-only public key for a context and index (needs an unlocked keychain)
bool authority_get_pubkey(const char* context, size_t context_len, uint32_t index, uint8_t pubkey[AUTH_PUBKEY_LEN]);

// Anti-exfil step 1: commit to the nonce, given the host's commitment H(entropy)
bool authority_signer_commit(const char* context, size_t context_len, uint32_t index,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN]);

// Anti-exfil step 2: sign, given the host entropy (checked against the commitment)
bool authority_sign(const char* context, size_t context_len, uint32_t index, const uint8_t hash[AUTH_HASH_LEN],
    const uint8_t host_commitment[AUTH_COMMITMENT_LEN], const uint8_t host_entropy[AUTH_ENTROPY_LEN],
    uint8_t sig[AUTH_SIG_LEN]);

#endif /* AUTHORITY_H_ */
