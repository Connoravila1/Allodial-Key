#ifndef AMALGAMATED_BUILD
#include "authority.h"
#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "keychain.h"
#include "sensitive.h"

#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

void authority_path(const char* context, const size_t context_len, const uint32_t index, uint32_t path[AUTH_PATH_LEN])
{
    JADE_ASSERT(context);
    JADE_ASSERT(context_len);
    JADE_ASSERT(index <= AUTH_KEY_INDEX_MAX);
    JADE_ASSERT(path);

    uint8_t h[SHA256_LEN];
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash((const unsigned char*)context, context_len, AUTH_TAG_CONTEXT, h, sizeof(h)));
    for (size_t i = 0; i < 4; ++i) {
        const uint32_t v = ((uint32_t)h[4 * i] << 24) | ((uint32_t)h[4 * i + 1] << 16) | ((uint32_t)h[4 * i + 2] << 8)
            | (uint32_t)h[4 * i + 3];
        path[i] = v | BIP32_INITIAL_HARDENED_CHILD;
    }
    path[4] = index | BIP32_INITIAL_HARDENED_CHILD;
}

void authority_message_hash(const char* context, const size_t context_len, const uint32_t index, const char* message,
    const size_t message_len, uint8_t hash[AUTH_HASH_LEN])
{
    JADE_ASSERT(auth_context_valid(context, context_len));
    JADE_ASSERT(auth_message_valid(message, message_len));
    JADE_ASSERT(index <= AUTH_KEY_INDEX_MAX);
    JADE_ASSERT(hash);

    uint8_t buf[1 + AUTH_CONTEXT_MAX_LEN + 4 + AUTH_MESSAGE_MAX_LEN];
    size_t n = 0;
    buf[n++] = (uint8_t)context_len;
    memcpy(buf + n, context, context_len);
    n += context_len;
    buf[n++] = (uint8_t)(index >> 24);
    buf[n++] = (uint8_t)(index >> 16);
    buf[n++] = (uint8_t)(index >> 8);
    buf[n++] = (uint8_t)index;
    memcpy(buf + n, message, message_len);
    n += message_len;
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, n, AUTH_TAG_MESSAGE, hash, AUTH_HASH_LEN));
}

// Derive the 32-byte secret for a context/index.  Caller must have pushed 'privkey'.
static bool derive_privkey(const char* context, const size_t context_len, const uint32_t index, uint8_t privkey[32])
{
    // The keychain always holds the BIP32 master key (the seed itself is only
    // in memory during setup), so the authority root is derived one-way from
    // it: HMAC-SHA512("authority/v0/root", master key || master chain code).
    const keychain_t* const kc = keychain_get();
    if (!kc || kc->xpriv.depth != 0 || kc->xpriv.priv_key[0] != BIP32_FLAG_KEY_PRIVATE) {
        return false;
    }

    uint32_t path[AUTH_PATH_LEN];
    authority_path(context, context_len, index, path);

    uint8_t master[64];
    struct ext_key root;
    struct ext_key derived;
    SENSITIVE_PUSH(master, sizeof(master));
    SENSITIVE_PUSH(&root, sizeof(root));
    SENSITIVE_PUSH(&derived, sizeof(derived));

    memcpy(master, kc->xpriv.priv_key + 1, 32);
    memcpy(master + 32, kc->xpriv.chain_code, 32);
    bool ok = bip32_key_from_seed_custom(master, sizeof(master), BIP32_VER_MAIN_PRIVATE,
                  (const unsigned char*)AUTH_ROOT_HMAC_KEY, strlen(AUTH_ROOT_HMAC_KEY), BIP32_FLAG_SKIP_HASH, &root)
            == WALLY_OK
        && bip32_key_from_parent_path(
               &root, path, AUTH_PATH_LEN, BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH, &derived)
            == WALLY_OK;
    if (ok) {
        JADE_ASSERT(derived.priv_key[0] == BIP32_FLAG_KEY_PRIVATE);
        memcpy(privkey, derived.priv_key + 1, 32);
    }

    SENSITIVE_POP(&derived);
    SENSITIVE_POP(&root);
    SENSITIVE_POP(master);
    return ok;
}

bool authority_get_pubkey(
    const char* context, const size_t context_len, const uint32_t index, uint8_t pubkey[AUTH_PUBKEY_LEN])
{
    JADE_ASSERT(pubkey);
    const secp256k1_context* const ctx = wally_get_secp_context();

    uint8_t privkey[32];
    secp256k1_keypair kp;
    SENSITIVE_PUSH(privkey, sizeof(privkey));
    SENSITIVE_PUSH(&kp, sizeof(kp));

    secp256k1_xonly_pubkey xpk;
    const bool ok = derive_privkey(context, context_len, index, privkey) && secp256k1_keypair_create(ctx, &kp, privkey)
        && secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp)
        && secp256k1_xonly_pubkey_serialize(ctx, pubkey, &xpk);

    SENSITIVE_POP(&kp);
    SENSITIVE_POP(privkey);
    return ok;
}

// secp256k1 group order n, big-endian
static const uint8_t ORDER_N[32] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41 };

// x := x mod n, for any 256-bit x (x < 2n, so at most one subtraction).
// Branch-free on the value of x.
static void reduce_mod_n(uint8_t x[32])
{
    uint8_t diff[32];
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        const int v = (int)x[i] - (int)ORDER_N[i] - borrow;
        diff[i] = (uint8_t)v;
        borrow = v < 0;
    }
    // borrow == 0 means x >= n: take diff
    const uint8_t mask = (uint8_t)(borrow - 1); // 0xff if x >= n, else 0x00
    for (size_t i = 0; i < 32; ++i) {
        x[i] = (uint8_t)((diff[i] & mask) | (x[i] & ~mask));
    }
    memset(diff, 0, sizeof(diff));
}

// k0, the committed base nonce, as in the BIP340 part of the Avila Labs
// anti-exfil standard (bip-anti-exfil.md 0.21.0, step 2):
//   d  = secret, negated if its point has odd y;  pk = x(d*G)
//   t0 = d xor tagged_hash("BIP0340/aux", hc)
//   k0 = tagged_hash("s2c/schnorr/nonce", t0 || pk || m || hc) mod n, fail if 0
// Outputs the keypair and k0.  Caller has pushed both.
static bool make_k0(const char* context, const size_t context_len, const uint32_t index,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN], secp256k1_keypair* kp,
    uint8_t k0[32])
{
    const secp256k1_context* const ctx = wally_get_secp_context();
    uint8_t privkey[32];
    uint8_t buf[32 + 32 + AUTH_HASH_LEN + AUTH_COMMITMENT_LEN]; // t0 || pk || m || hc
    secp256k1_xonly_pubkey xpk;
    int parity = 0;
    SENSITIVE_PUSH(privkey, sizeof(privkey));
    SENSITIVE_PUSH(buf, sizeof(buf));

    bool ok = derive_privkey(context, context_len, index, privkey) && secp256k1_keypair_create(ctx, kp, privkey)
        && secp256k1_keypair_xonly_pub(ctx, &xpk, &parity, kp)
        && secp256k1_xonly_pubkey_serialize(ctx, buf + 32, &xpk);
    if (ok && parity) {
        ok = secp256k1_ec_seckey_negate(ctx, privkey);
    }
    if (ok) {
        uint8_t mask[32];
        JADE_WALLY_VERIFY(
            wally_bip340_tagged_hash(host_commitment, AUTH_COMMITMENT_LEN, "BIP0340/aux", mask, sizeof(mask)));
        for (size_t i = 0; i < 32; ++i) {
            buf[i] = privkey[i] ^ mask[i];
        }
        memcpy(buf + 64, hash, AUTH_HASH_LEN);
        memcpy(buf + 64 + AUTH_HASH_LEN, host_commitment, AUTH_COMMITMENT_LEN);
        JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, sizeof(buf), AUTH_TAG_S2C_NONCE, k0, 32));
        reduce_mod_n(k0);
        ok = secp256k1_ec_seckey_verify(ctx, k0); // fails only if k0 == 0
    }

    SENSITIVE_POP(buf);
    SENSITIVE_POP(privkey);
    return ok;
}

bool authority_signer_commit(const char* context, const size_t context_len, const uint32_t index,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN])
{
    JADE_ASSERT(hash);
    JADE_ASSERT(host_commitment);
    JADE_ASSERT(signer_commitment);
    const secp256k1_context* const ctx = wally_get_secp_context();

    uint8_t k0[32];
    secp256k1_keypair kp;
    SENSITIVE_PUSH(k0, sizeof(k0));
    SENSITIVE_PUSH(&kp, sizeof(kp));

    secp256k1_pubkey r0;
    size_t len = AUTH_SIGNER_COMMITMENT_LEN;
    const bool ok = make_k0(context, context_len, index, hash, host_commitment, &kp, k0)
        && secp256k1_ec_pubkey_create(ctx, &r0, k0)
        && secp256k1_ec_pubkey_serialize(ctx, signer_commitment, &len, &r0, SECP256K1_EC_COMPRESSED)
        && len == AUTH_SIGNER_COMMITMENT_LEN;

    SENSITIVE_POP(&kp);
    SENSITIVE_POP(k0);
    return ok;
}

// Nonce function that returns a nonce fixed in advance (passed as 'data')
static int fixed_nonce(unsigned char* nonce32, const unsigned char* msg, size_t msglen, const unsigned char* key32,
    const unsigned char* xonly_pk32, const unsigned char* algo, size_t algolen, void* data)
{
    (void)msg;
    (void)msglen;
    (void)key32;
    (void)xonly_pk32;
    (void)algo;
    (void)algolen;
    if (!data) {
        return 0;
    }
    memcpy(nonce32, data, 32);
    return 1;
}

bool authority_sign(const char* context, const size_t context_len, const uint32_t index,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    const uint8_t host_entropy[AUTH_ENTROPY_LEN], uint8_t sig[AUTH_SIG_LEN])
{
    JADE_ASSERT(hash);
    JADE_ASSERT(host_commitment);
    JADE_ASSERT(host_entropy);
    JADE_ASSERT(sig);
    const secp256k1_context* const ctx = wally_get_secp_context();

    // The entropy must open the commitment the host made before it saw R0
    uint8_t check[32];
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(host_entropy, AUTH_ENTROPY_LEN, AUTH_TAG_S2C_DATA, check, sizeof(check)));
    if (memcmp(check, host_commitment, sizeof(check))) {
        return false;
    }

    uint8_t k[32];
    secp256k1_keypair kp;
    SENSITIVE_PUSH(k, sizeof(k));
    SENSITIVE_PUSH(&kp, sizeof(kp));

    // k' = k0 + t, t = tagged_hash("s2c/schnorr/point", R0 || rho), fail if t >= n
    secp256k1_pubkey r0;
    uint8_t r0_ser[33];
    uint8_t tweak_in[33 + AUTH_ENTROPY_LEN];
    uint8_t tweak[32];
    size_t len = sizeof(r0_ser);
    bool ok = make_k0(context, context_len, index, hash, host_commitment, &kp, k)
        && secp256k1_ec_pubkey_create(ctx, &r0, k)
        && secp256k1_ec_pubkey_serialize(ctx, r0_ser, &len, &r0, SECP256K1_EC_COMPRESSED);
    if (ok) {
        memcpy(tweak_in, r0_ser, 33);
        memcpy(tweak_in + 33, host_entropy, AUTH_ENTROPY_LEN);
        JADE_WALLY_VERIFY(wally_bip340_tagged_hash(tweak_in, sizeof(tweak_in), AUTH_TAG_S2C_POINT, tweak, sizeof(tweak)));
        // tweak_add fails if tweak >= n or the sum is zero: both are failures in the standard
        ok = secp256k1_ec_seckey_tweak_add(ctx, k, tweak);
    }

    // BIP340 sign with nonce k' (libsecp negates it if W = k'*G has odd y)
    if (ok) {
        secp256k1_schnorrsig_extraparams params = SECP256K1_SCHNORRSIG_EXTRAPARAMS_INIT;
        params.noncefp = fixed_nonce;
        params.ndata = k;
        ok = secp256k1_schnorrsig_sign_custom(ctx, sig, hash, AUTH_HASH_LEN, &kp, &params);
    }

    // Run the host's checks ourselves before releasing anything (standard,
    // step 4): x(W) with W = k'*G = R0 + t*G must be r, and the signature valid.
    if (ok) {
        secp256k1_xonly_pubkey xpk;
        secp256k1_pubkey w;
        uint8_t w_ser[33];
        size_t w_len = sizeof(w_ser);
        ok = secp256k1_ec_pubkey_create(ctx, &w, k)
            && secp256k1_ec_pubkey_serialize(ctx, w_ser, &w_len, &w, SECP256K1_EC_COMPRESSED)
            && !memcmp(w_ser + 1, sig, 32) && secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp)
            && secp256k1_schnorrsig_verify(ctx, sig, hash, AUTH_HASH_LEN, &xpk);
    }
    if (!ok) {
        memset(sig, 0, AUTH_SIG_LEN);
    }

    SENSITIVE_POP(&kp);
    SENSITIVE_POP(k);
    return ok;
}
#endif // AMALGAMATED_BUILD
