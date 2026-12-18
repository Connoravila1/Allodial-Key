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

void authority_context_words(const char* context, const size_t context_len, uint32_t words[4])
{
    JADE_ASSERT(auth_context_valid(context, context_len));
    JADE_ASSERT(words);

    uint8_t h[SHA256_LEN];
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash((const unsigned char*)context, context_len, AUTH_TAG_CONTEXT, h, sizeof(h)));
    for (size_t i = 0; i < 4; ++i) {
        const uint32_t v = ((uint32_t)h[4 * i] << 24) | ((uint32_t)h[4 * i + 1] << 16) | ((uint32_t)h[4 * i + 2] << 8)
            | (uint32_t)h[4 * i + 3];
        words[i] = v & AUTH_INDEX_MAX;
    }
}

void authority_message_hash(const char* context, const size_t context_len, const char* message,
    const size_t message_len, uint8_t hash[AUTH_HASH_LEN])
{
    JADE_ASSERT(auth_context_valid(context, context_len));
    JADE_ASSERT(auth_message_valid(message, message_len));
    JADE_ASSERT(hash);

    uint8_t buf[1 + AUTH_CONTEXT_MAX_LEN + AUTH_MESSAGE_MAX_LEN];
    size_t n = 0;
    buf[n++] = (uint8_t)context_len;
    memcpy(buf + n, context, context_len);
    n += context_len;
    memcpy(buf + n, message, message_len);
    n += message_len;
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, n, AUTH_TAG_MESSAGE, hash, AUTH_HASH_LEN));
}

void authority_replace_hash(const char* context, const size_t context_len, const uint32_t generation,
    const uint8_t everyday_pubkey[AUTH_PUBKEY_LEN], uint8_t hash[AUTH_HASH_LEN])
{
    JADE_ASSERT(auth_context_valid(context, context_len));
    JADE_ASSERT(generation <= AUTH_INDEX_MAX);
    JADE_ASSERT(everyday_pubkey);
    JADE_ASSERT(hash);

    uint8_t buf[1 + AUTH_CONTEXT_MAX_LEN + 4 + AUTH_PUBKEY_LEN];
    size_t n = 0;
    buf[n++] = (uint8_t)context_len;
    memcpy(buf + n, context, context_len);
    n += context_len;
    buf[n++] = (uint8_t)(generation >> 24);
    buf[n++] = (uint8_t)(generation >> 16);
    buf[n++] = (uint8_t)(generation >> 8);
    buf[n++] = (uint8_t)generation;
    memcpy(buf + n, everyday_pubkey, AUTH_PUBKEY_LEN);
    n += AUTH_PUBKEY_LEN;
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, n, AUTH_TAG_REPLACE, hash, AUTH_HASH_LEN));
}

// Private derivation from the BIP32 master key of a slot of the key set (slot 1 is the keychain's own).
// Caller has pushed 'out'.
static bool derive_from_master(const uint8_t slot, const bool old, const uint32_t* path, const size_t path_len, struct ext_key* out)
{
    struct ext_key master;
    SENSITIVE_PUSH(&master, sizeof(master));
    const bool ok = keychain_slot_master(slot, old, &master) && master.depth == 0
        && master.priv_key[0] == BIP32_FLAG_KEY_PRIVATE
        && bip32_key_from_parent_path(&master, path, path_len, BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH, out)
            == WALLY_OK
        && out->priv_key[0] == BIP32_FLAG_KEY_PRIVATE;
    SENSITIVE_POP(&master);
    return ok;
}

static void owner_path(const uint32_t wallet, const char* context, const size_t context_len,
    uint32_t path[AUTH_OWNER_PATH_LEN])
{
    JADE_ASSERT(wallet <= AUTH_INDEX_MAX);
    path[0] = AUTH_PURPOSE | BIP32_INITIAL_HARDENED_CHILD;
    path[1] = wallet | BIP32_INITIAL_HARDENED_CHILD;
    path[2] = AUTH_BRANCH_OWNER | BIP32_INITIAL_HARDENED_CHILD;
    authority_context_words(context, context_len, path + 3);
}

static void everyday_path(const uint32_t wallet, const uint32_t generation, const char* context,
    const size_t context_len, uint32_t path[AUTH_EVERYDAY_PATH_LEN])
{
    JADE_ASSERT(wallet <= AUTH_INDEX_MAX);
    JADE_ASSERT(generation <= AUTH_INDEX_MAX);
    path[0] = AUTH_PURPOSE | BIP32_INITIAL_HARDENED_CHILD;
    path[1] = wallet | BIP32_INITIAL_HARDENED_CHILD;
    path[2] = AUTH_BRANCH_EVERYDAY | BIP32_INITIAL_HARDENED_CHILD;
    path[3] = generation | BIP32_INITIAL_HARDENED_CHILD;
    if (context) {
        authority_context_words(context, context_len, path + 4);
        for (size_t i = 4; i < AUTH_EVERYDAY_PATH_LEN; ++i) {
            path[i] |= BIP32_INITIAL_HARDENED_CHILD;
        }
    }
}

// The owner key's 32-byte secret for (wallet, context).  Caller has pushed 'privkey'.
static bool owner_privkey(const uint8_t slot, const bool old, const uint32_t wallet, const char* context, const size_t context_len, uint8_t privkey[32])
{
    uint32_t path[AUTH_OWNER_PATH_LEN];
    owner_path(wallet, context, context_len, path);
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    const bool ok = derive_from_master(slot, old, path, AUTH_OWNER_PATH_LEN, &derived);
    if (ok) {
        memcpy(privkey, derived.priv_key + 1, 32);
    }
    SENSITIVE_POP(&derived);
    return ok;
}

bool authority_owner_hashkey(
    const uint8_t slot, const bool old, const uint32_t wallet, const char* context, const size_t context_len, auth_hs_key_t* key)
{
    JADE_ASSERT(wallet <= AUTH_INDEX_MAX);
    JADE_ASSERT(key);
    uint32_t path[AUTH_HASH_PATH_LEN];
    path[0] = AUTH_PURPOSE | BIP32_INITIAL_HARDENED_CHILD;
    path[1] = wallet | BIP32_INITIAL_HARDENED_CHILD;
    path[2] = AUTH_BRANCH_HASH | BIP32_INITIAL_HARDENED_CHILD;
    authority_context_words(context, context_len, path + 3);
    for (size_t i = 3; i < AUTH_HASH_PATH_LEN; ++i) {
        path[i] |= BIP32_INITIAL_HARDENED_CHILD;
    }
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    const bool ok = derive_from_master(slot, old, path, AUTH_HASH_PATH_LEN, &derived);
    if (ok) {
        auth_hs_key(derived.priv_key + 1, key);
    }
    SENSITIVE_POP(&derived);
    return ok;
}

static bool xonly_from_privkey(const uint8_t privkey[32], uint8_t pubkey[AUTH_PUBKEY_LEN])
{
    const secp256k1_context* const ctx = wally_get_secp_context();
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey xpk;
    SENSITIVE_PUSH(&kp, sizeof(kp));
    const bool ok = secp256k1_keypair_create(ctx, &kp, privkey) && secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp)
        && secp256k1_xonly_pubkey_serialize(ctx, pubkey, &xpk);
    SENSITIVE_POP(&kp);
    return ok;
}

bool authority_owner_pubkey(const uint8_t slot, const bool old,
    const uint32_t wallet, const char* context, const size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN])
{
    JADE_ASSERT(pubkey);
    uint8_t privkey[32];
    SENSITIVE_PUSH(privkey, sizeof(privkey));
    const bool ok = owner_privkey(slot, old, wallet, context, context_len, privkey) && xonly_from_privkey(privkey, pubkey);
    SENSITIVE_POP(privkey);
    return ok;
}

// The everyday private key for (wallet, generation, context): with one seed that seed's key, with n > 1
// seeds the integer TH("authority/v0/everyday-multi", k_1 || ... || k_n) mod the curve order, k_i the
// seed i's everyday key for the context, so every seed is needed to make it (refused if zero).
// Caller has pushed 'key'.
static bool everyday_seckey(const uint32_t wallet, const uint32_t generation, const char* context,
    const size_t context_len, uint8_t key[AUTH_PRIVKEY_LEN])
{
    const uint8_t n = keychain_slot_count();
    uint32_t path[AUTH_EVERYDAY_PATH_LEN];
    everyday_path(wallet, generation, context, context_len, path);
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    uint8_t keys[KEYCHAIN_SLOTS_MAX * AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(keys, sizeof(keys));
    bool ok = true;
    for (uint8_t slot = 1; ok && slot <= n; ++slot) {
        ok = derive_from_master(slot, false, path, AUTH_EVERYDAY_PATH_LEN, &derived);
        if (ok) {
            memcpy(keys + (size_t)(slot - 1) * AUTH_PRIVKEY_LEN, derived.priv_key + 1, AUTH_PRIVKEY_LEN);
        }
    }
    if (ok && n == 1) {
        memcpy(key, keys, AUTH_PRIVKEY_LEN);
    } else if (ok) {
        ok = wally_bip340_tagged_hash(keys, (size_t)n * AUTH_PRIVKEY_LEN, AUTH_TAG_EVERYDAY_MULTI, key, AUTH_PRIVKEY_LEN)
            == WALLY_OK;
        if (ok) {
            reduce_mod_n(key);
            ok = secp256k1_ec_seckey_verify(wally_get_secp_context(), key); // fails only if the key is 0
        }
    }
    SENSITIVE_POP(keys);
    SENSITIVE_POP(&derived);
    return ok;
}

bool authority_everyday_pubkey(const uint32_t wallet, const uint32_t generation, const char* context,
    const size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN])
{
    JADE_ASSERT(context);
    JADE_ASSERT(pubkey);
    uint8_t key[AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(key, sizeof(key));
    const bool ok = everyday_seckey(wallet, generation, context, context_len, key) && xonly_from_privkey(key, pubkey);
    SENSITIVE_POP(key);
    return ok;
}

bool authority_chain_anchor(const uint32_t wallet, const uint32_t generation, const char* context,
    const size_t context_len, const uint32_t series, const uint32_t length, uint8_t anchor[AUTH_HASH_LEN])
{
    JADE_ASSERT(anchor);
    if (generation > AUTH_GENERATION_MAX || series > AUTH_SEQUENCE_MAX || length == 0 || length > AUTH_CHAIN_LENGTH_MAX) {
        return false;
    }
    // k || be32(series), then the chain proper: the tag hash is computed once, as a tagged hash is
    // SHA256(SHA256(tag) || SHA256(tag) || data) and the chain is long
    uint8_t seed_in[AUTH_PRIVKEY_LEN + 4];
    SENSITIVE_PUSH(seed_in, sizeof(seed_in));
    uint8_t x[AUTH_HASH_LEN];
    SENSITIVE_PUSH(x, sizeof(x));
    bool ok = everyday_seckey(wallet, generation, context, context_len, seed_in);
    if (ok) {
        seed_in[AUTH_PRIVKEY_LEN] = (uint8_t)(series >> 24);
        seed_in[AUTH_PRIVKEY_LEN + 1] = (uint8_t)(series >> 16);
        seed_in[AUTH_PRIVKEY_LEN + 2] = (uint8_t)(series >> 8);
        seed_in[AUTH_PRIVKEY_LEN + 3] = (uint8_t)series;
        ok = wally_bip340_tagged_hash(seed_in, sizeof(seed_in), AUTH_TAG_CHAIN_SEED, x, sizeof(x)) == WALLY_OK;
    }
    if (ok) {
        uint8_t tag_hash[SHA256_LEN];
        uint8_t buf[2 * SHA256_LEN + 4 + AUTH_HASH_LEN];
        ok = wally_sha256((const unsigned char*)AUTH_TAG_CHAIN, strlen(AUTH_TAG_CHAIN), tag_hash, sizeof(tag_hash))
            == WALLY_OK;
        memcpy(buf, tag_hash, SHA256_LEN);
        memcpy(buf + SHA256_LEN, tag_hash, SHA256_LEN);
        for (uint32_t i = 1; ok && i <= length; ++i) {
            buf[2 * SHA256_LEN] = (uint8_t)(i >> 24);
            buf[2 * SHA256_LEN + 1] = (uint8_t)(i >> 16);
            buf[2 * SHA256_LEN + 2] = (uint8_t)(i >> 8);
            buf[2 * SHA256_LEN + 3] = (uint8_t)i;
            memcpy(buf + 2 * SHA256_LEN + 4, x, AUTH_HASH_LEN);
            ok = wally_sha256(buf, sizeof(buf), x, sizeof(x)) == WALLY_OK;
        }
        if (ok) {
            memcpy(anchor, x, AUTH_HASH_LEN);
        }
    }
    SENSITIVE_POP(x);
    SENSITIVE_POP(seed_in);
    return ok;
}

bool authority_watchonly(const uint8_t slot,
    const uint32_t wallet, uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t pubkey[AUTH_EC_PUBKEY_LEN])
{
    JADE_ASSERT(wallet <= AUTH_INDEX_MAX);
    JADE_ASSERT(chain_code);
    JADE_ASSERT(pubkey);
    const uint32_t path[3] = { AUTH_PURPOSE | BIP32_INITIAL_HARDENED_CHILD, wallet | BIP32_INITIAL_HARDENED_CHILD,
        AUTH_BRANCH_OWNER | BIP32_INITIAL_HARDENED_CHILD };
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    const bool ok = derive_from_master(slot, false, path, 3, &derived);
    if (ok) {
        memcpy(chain_code, derived.chain_code, AUTH_CHAIN_CODE_LEN);
        memcpy(pubkey, derived.pub_key, AUTH_EC_PUBKEY_LEN);
    }
    SENSITIVE_POP(&derived);
    return ok;
}

bool authority_everyday_branch(const uint8_t slot, const uint32_t wallet, const uint32_t generation,
    uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t privkey[AUTH_PRIVKEY_LEN])
{
    JADE_ASSERT(chain_code);
    JADE_ASSERT(privkey);
    uint32_t path[AUTH_EVERYDAY_PATH_LEN];
    everyday_path(wallet, generation, NULL, 0, path);
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    const bool ok = derive_from_master(slot, false, path, 4, &derived);
    if (ok) {
        memcpy(chain_code, derived.chain_code, AUTH_CHAIN_CODE_LEN);
        memcpy(privkey, derived.priv_key + 1, AUTH_PRIVKEY_LEN);
    }
    SENSITIVE_POP(&derived);
    return ok;
}

// k0, the committed base nonce, as in the BIP340 part of the Avila Labs
// anti-exfil standard (bip-anti-exfil.md 0.21.0, step 2):
//   d  = secret, negated if its point has odd y;  pk = x(d*G)
//   t0 = d xor tagged_hash("BIP0340/aux", hc)
//   k0 = tagged_hash("s2c/schnorr/nonce", t0 || pk || m || hc) mod n, fail if 0
// Outputs the keypair and k0.  Caller has pushed both.
static bool make_k0(const uint8_t slot, const bool old, const uint32_t wallet, const char* context, const size_t context_len,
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

    bool ok = owner_privkey(slot, old, wallet, context, context_len, privkey) && secp256k1_keypair_create(ctx, kp, privkey)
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

bool authority_signer_commit(const uint8_t slot, const bool old, const uint32_t wallet, const char* context, const size_t context_len,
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
    const bool ok = make_k0(slot, old, wallet, context, context_len, hash, host_commitment, &kp, k0)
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

bool authority_sign(const uint8_t slot, const bool old, const uint32_t wallet, const char* context, const size_t context_len,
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
    bool ok = make_k0(slot, old, wallet, context, context_len, hash, host_commitment, &kp, k)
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

// TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ... || curve_n || hash_n)
void authority_key_set_hash(const uint8_t threshold, const uint8_t n, const uint8_t pubkeys[][AUTH_PUBKEY_LEN],
    const uint8_t hash_pubkeys[][AUTH_HS_PK_LEN], uint8_t out[AUTH_HASH_LEN])
{
    JADE_ASSERT(n >= 1 && n <= KEYCHAIN_SLOTS_MAX);
    uint8_t buf[2 + KEYCHAIN_SLOTS_MAX * (AUTH_PUBKEY_LEN + AUTH_HS_PK_LEN)];
    size_t len = 0;
    buf[len++] = threshold;
    buf[len++] = n;
    for (uint8_t i = 0; i < n; ++i) {
        memcpy(buf + len, pubkeys[i], AUTH_PUBKEY_LEN);
        len += AUTH_PUBKEY_LEN;
        memcpy(buf + len, hash_pubkeys[i], AUTH_HS_PK_LEN);
        len += AUTH_HS_PK_LEN;
    }
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, len, AUTH_TAG_KEYSET, out, AUTH_HASH_LEN));
}

bool authority_owner_slot_keys(const uint8_t slot, const bool old, const uint32_t wallet, const char* context,
    const size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN], uint8_t hash_pubkey[AUTH_HS_PK_LEN])
{
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    const bool ok = authority_owner_pubkey(slot, old, wallet, context, context_len, pubkey)
        && authority_owner_hashkey(slot, old, wallet, context, context_len, &hkey);
    if (ok) {
        auth_hs_public(&hkey, hash_pubkey);
    }
    SENSITIVE_POP(&hkey);
    return ok;
}
#endif // AMALGAMATED_BUILD
