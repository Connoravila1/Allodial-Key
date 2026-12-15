"""Key derivation, mirroring the device (main/authority.c).

seed  = BIP39 seed (mnemonic + optional passphrase)
m     = BIP32 master from seed ("Bitcoin seed"): key k_m, chain code c_m
        (the device keeps m, not the seed, so everything starts from m)
root  = HMAC-SHA512("authority/v0/root", ser256(k_m) || c_m), split as a BIP32
        master: a one-way branch no Bitcoin wallet derives from
h     = tagged_hash("authority/v0/context", context)
path  = h[0:4]' / h[4:8]' / h[8:12]' / h[12:16]' / index'   (all hardened)
key   = BIP32 private derivation of path; signs as an x-only BIP340 key

Only tests and recovery tools need this on a computer.  In normal use the
seed stays on the device and the host only ever sees public keys.
"""

import hashlib
import unicodedata

from .secp import N, G, hmac_sha512, point_mul, ser_compressed, tagged_hash, xonly_pubkey

ROOT_HMAC_KEY = b'authority/v0/root'
BITCOIN_HMAC_KEY = b'Bitcoin seed'
CONTEXT_TAG = 'authority/v0/context'
HARDENED = 0x80000000


def bip39_seed(mnemonic: str, passphrase: str = '') -> bytes:
    m = unicodedata.normalize('NFKD', ' '.join(mnemonic.split()))
    salt = unicodedata.normalize('NFKD', 'mnemonic' + passphrase)
    return hashlib.pbkdf2_hmac('sha512', m.encode(), salt.encode(), 2048)


def master_key(seed: bytes, hmac_key: bytes = ROOT_HMAC_KEY):
    i = hmac_sha512(hmac_key, seed)
    k = int.from_bytes(i[:32], 'big')
    if not 0 < k < N:
        raise ValueError('invalid master key')
    return k, i[32:]


def ckd_priv(k: int, chain: bytes, index: int):
    if index >= HARDENED:
        data = b'\x00' + k.to_bytes(32, 'big') + index.to_bytes(4, 'big')
    else:
        data = ser_compressed(point_mul(G, k)) + index.to_bytes(4, 'big')
    i = hmac_sha512(chain, data)
    il = int.from_bytes(i[:32], 'big')
    child = (il + k) % N
    if il >= N or child == 0:
        raise ValueError('invalid child key')
    return child, i[32:]


def context_path(context: str, index: int = 0):
    if not 0 <= index < HARDENED:
        raise ValueError('bad key index')
    h = tagged_hash(CONTEXT_TAG, context.encode('ascii'))
    path = [int.from_bytes(h[4 * i:4 * i + 4], 'big') | HARDENED for i in range(4)]
    return path + [index | HARDENED]


def authority_root(seed: bytes):
    km, cm = master_key(seed, BITCOIN_HMAC_KEY)
    return master_key(km.to_bytes(32, 'big') + cm, ROOT_HMAC_KEY)


def derive(seed: bytes, path, hmac_key: bytes = None) -> bytes:
    """Authority derivation by default; with hmac_key, a plain BIP32 tree (tests)."""
    k, c = master_key(seed, hmac_key) if hmac_key else authority_root(seed)
    for i in path:
        k, c = ckd_priv(k, c, i)
    return k.to_bytes(32, 'big')


def context_seckey(seed: bytes, context: str, index: int = 0) -> bytes:
    return derive(seed, context_path(context, index))


def context_pubkey(seed: bytes, context: str, index: int = 0) -> bytes:
    return xonly_pubkey(context_seckey(seed, context, index))
