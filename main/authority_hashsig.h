#ifndef AUTHORITY_HASHSIG_H_
#define AUTHORITY_HASHSIG_H_

// Stateless hash-based signatures for owner keys (the quantum path).
// SHA-256 only.  host/authority/hashsig.py is the reference; this file
// must give byte-identical keys and signatures.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_HS_N 16
#define AUTH_HS_PK_LEN (2 * AUTH_HS_N)
#define AUTH_HS_SIG_LEN 9536
#define AUTH_HS_COMMITMENT_LEN 32
#define AUTH_HS_ENTROPY_LEN 32

typedef struct {
    uint8_t sk_seed[AUTH_HS_N];
    uint8_t sk_prf[AUTH_HS_N];
    uint8_t pk_seed[AUTH_HS_N];
    uint8_t root[AUTH_HS_N];
    uint32_t mid[8]; // SHA-256 state after the key's fixed first block
} auth_hs_key_t;

// Key from 32 secret bytes (a hardened BIP32 private key); computes the root.
void auth_hs_key(const uint8_t secret[32], auth_hs_key_t* key);
void auth_hs_public(const auth_hs_key_t* key, uint8_t pk[AUTH_HS_PK_LEN]);

// The device's part of the randomizer, committed to before the host reveals its entropy.
void auth_hs_device_part(const auth_hs_key_t* key, const uint8_t* msg, size_t msg_len,
    const uint8_t host_commitment[AUTH_HS_COMMITMENT_LEN], uint8_t rdev[AUTH_HS_N]);
void auth_hs_randomizer(
    const uint8_t rdev[AUTH_HS_N], const uint8_t host_entropy[AUTH_HS_ENTROPY_LEN], uint8_t r[AUTH_HS_N]);

void auth_hs_sign(const auth_hs_key_t* key, const uint8_t* msg, size_t msg_len, const uint8_t r[AUTH_HS_N],
    uint8_t sig[AUTH_HS_SIG_LEN]);
bool auth_hs_verify(const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, size_t msg_len, const uint8_t* sig,
    size_t sig_len);

// Plain SHA-256 and BIP340 tagged hash, also used by the tests
void auth_hs_sha256(const uint8_t* data, size_t len, uint8_t out[32]);

#endif
