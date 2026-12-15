#ifndef AUTHORITY_H_
#define AUTHORITY_H_

// Authority keys: per-context BIP340 keys derived from the wallet seed on a
// tree separate from any Bitcoin key, and anti-exfil signing of statements.
// See docs/AUTHORITY.md.

#include "authority_statement.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Domain-separation strings.  Changing any of these changes every key and
// signature: they carry a version so a later format can live beside this one.
#define AUTH_ROOT_HMAC_KEY "authority/v0/root"
#define AUTH_TAG_CONTEXT "authority/v0/context"
#define AUTH_TAG_STATEMENT "authority/v0/statement"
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

// The statement id: the 32-byte message that is signed
void authority_statement_hash(const uint8_t* bytes, size_t len, uint8_t hash[AUTH_HASH_LEN]);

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
