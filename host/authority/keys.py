"""The key tree, mirroring the device (main/authority.c).  See docs/DESIGN.md.

Plain BIP32 on secp256k1 from the BIP39 seed, under purpose P = 75698983:

  m / P' / w' / 0'                       owner branch of wallet w: its xpub is the watch-only key
              / 0' / c0 / c1 / c2 / c3   owner key for context c (non-hardened: computable from the watch-only key)
              / 1' / g'                  everyday branch, generation g: given to a computer
              / 1' / g' / c0' / ... c3'  everyday key for context c (hardened)
              / 2'                       reserved: quantum switch pool

  ci = be32(h[4i:4i+4]) & 0x7fffffff,  h = tagged_hash("authority/v0/context", context)

Every key signs as an x-only BIP340 key, untweaked.

With several seeds each derives this tree, an account holds one owner key pair per seed (a slot), any m of
them sign an owner action, and the everyday key for a context is made from all the seeds' everyday keys
(everyday_combine): every seed must be present to derive it.
"""

import hashlib
import os
import unicodedata

from .secp import G, N, hmac_sha512, parse_compressed, point_add, point_mul, ser_compressed, tagged_hash, \
    xonly_pubkey

PURPOSE = 75698983
HARDENED = 0x80000000
INDEX_MAX = HARDENED - 1  # wallets and generations: 0 .. 2^31 - 1
CONTEXT_TAG = 'authority/v0/context'
REPLACE_TAG = 'authority/v0/replace'
KEYSET_TAG = 'authority/v0/keyset'
EVERYDAY_MULTI_TAG = 'authority/v0/everyday-multi'
SLOTS_MAX = 15            # an account holds 1 to 15 key pairs, one per seed, of which any m sign
OWNER, EVERYDAY, HASH = 0, 1, 2   # HASH: owner hash-based keys, m/P'/w'/2'/c0'/c1'/c2'/c3'


def bip39_seed(mnemonic: str, passphrase: str = '') -> bytes:
    m = unicodedata.normalize('NFKD', ' '.join(mnemonic.split()))
    salt = unicodedata.normalize('NFKD', 'mnemonic' + passphrase)
    return hashlib.pbkdf2_hmac('sha512', m.encode(), salt.encode(), 2048)


_WORDLIST = None
WORDLIST_SHA256 = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'  # libwally's english.txt


def wordlist():
    """The 2048 English BIP39 words, checked against the libwally file's hash."""
    global _WORDLIST
    if _WORDLIST is None:
        with open(os.path.join(os.path.dirname(__file__), 'bip39-english.txt'), 'rb') as f:
            raw = f.read()
        if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
            raise ValueError('bip39 wordlist does not match libwally')
        words = raw.decode('ascii').split()
        if len(words) != 2048:
            raise ValueError('bad bip39 wordlist')
        _WORDLIST = words
    return _WORDLIST


def _entropy_to_words(entropy: bytes):
    bits = len(entropy) * 8
    cs = bits // 32
    v = (int.from_bytes(entropy, 'big') << cs) | (hashlib.sha256(entropy).digest()[0] >> (8 - cs))
    wl = wordlist()
    n = (bits + cs) // 11
    return [wl[(v >> (11 * (n - 1 - i))) & 2047] for i in range(n)]


def new_mnemonic(words: int = 12) -> str:
    """A fresh random BIP39 mnemonic.  For tests: real seeds belong on the device."""
    if words not in (12, 15, 18, 21, 24):
        raise ValueError('words must be 12, 15, 18, 21 or 24')
    return ' '.join(_entropy_to_words(os.urandom(words * 4 // 3)))


def mnemonic_valid(mnemonic: str) -> bool:
    """True if every word is in the English list and the checksum matches."""
    try:
        words = unicodedata.normalize('NFKD', mnemonic).split()
        if len(words) not in (12, 15, 18, 21, 24):
            return False
        index = {w: i for i, w in enumerate(wordlist())}
        v = 0
        for w in words:
            v = (v << 11) | index[w]
        cs = len(words) // 3
        entropy = (v >> cs).to_bytes((len(words) * 11 - cs) // 8, 'big')
        return _entropy_to_words(entropy) == words
    except (KeyError, ValueError, TypeError):
        return False


def master_key(seed: bytes):
    i = hmac_sha512(b'Bitcoin seed', seed)  # BIP32's own constant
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


def ckd_pub(point, chain: bytes, index: int):
    if index >= HARDENED:
        raise ValueError('hardened step needs the private key')
    i = hmac_sha512(chain, ser_compressed(point) + index.to_bytes(4, 'big'))
    il = int.from_bytes(i[:32], 'big')
    if il >= N:
        raise ValueError('invalid child key')
    child = point_add(point_mul(G, il), point)
    if child is None:
        raise ValueError('invalid child key')
    return child, i[32:]


def _index(v: int, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= INDEX_MAX:
        raise ValueError(f'bad {what}')
    return v


def context_words(context: str):
    h = tagged_hash(CONTEXT_TAG, context.encode('ascii'))
    return [int.from_bytes(h[4 * i:4 * i + 4], 'big') & INDEX_MAX for i in range(4)]


def owner_branch_path(wallet: int):
    return [PURPOSE | HARDENED, _index(wallet, 'wallet') | HARDENED, OWNER | HARDENED]


def owner_path(wallet: int, context: str):
    return owner_branch_path(wallet) + context_words(context)


def everyday_branch_path(wallet: int, generation: int):
    return [PURPOSE | HARDENED, _index(wallet, 'wallet') | HARDENED, EVERYDAY | HARDENED,
            _index(generation, 'generation') | HARDENED]


def everyday_subpath(context: str):
    return [w | HARDENED for w in context_words(context)]


def hash_key_path(wallet: int, context: str):
    return [PURPOSE | HARDENED, _index(wallet, 'wallet') | HARDENED, HASH | HARDENED] + \
        [w | HARDENED for w in context_words(context)]


def derive(seed: bytes, path):
    """(private key int, chain code) at path."""
    k, c = master_key(seed)
    for i in path:
        k, c = ckd_priv(k, c, i)
    return k, c


# -- what the device holds (the seed) ------------------------------------------

def owner_seckey(seed: bytes, wallet: int, context: str) -> bytes:
    return derive(seed, owner_path(wallet, context))[0].to_bytes(32, 'big')


def owner_pubkey(seed: bytes, wallet: int, context: str) -> bytes:
    return xonly_pubkey(owner_seckey(seed, wallet, context))


def owner_hash_key(seed: bytes, wallet: int, context: str):
    """The owner's hash-based key for a context (hashsig.Key).  Hardened all
    the way down: nothing public, the watch-only key included, says anything
    about it."""
    from . import hashsig
    return hashsig.Key(derive(seed, hash_key_path(wallet, context))[0].to_bytes(32, 'big'))


def watchonly_key(seed: bytes, wallet: int):
    """(chain code, 33-byte compressed public key) of the owner branch."""
    k, c = derive(seed, owner_branch_path(wallet))
    return c, ser_compressed(point_mul(G, k))


def everyday_branch(seed: bytes, wallet: int, generation: int):
    """(chain code, 32-byte private key) of an everyday branch."""
    k, c = derive(seed, everyday_branch_path(wallet, generation))
    return c, k.to_bytes(32, 'big')


# -- what a watch-only holder can do -------------------------------------------

def owner_pubkey_from_watchonly(chain_code: bytes, pubkey33: bytes, context: str) -> bytes:
    if len(chain_code) != 32:
        raise ValueError('bad watch-only key')
    p, c = parse_compressed(pubkey33), chain_code
    for i in context_words(context):
        p, c = ckd_pub(p, c, i)
    return p[0].to_bytes(32, 'big')


# -- what an everyday holder can do --------------------------------------------

def everyday_seckey_from_branch(chain_code: bytes, privkey: bytes, context: str) -> bytes:
    k, c = int.from_bytes(privkey, 'big'), chain_code
    if not 0 < k < N or len(c) != 32 or len(privkey) != 32:
        raise ValueError('bad everyday branch')
    for i in everyday_subpath(context):
        k, c = ckd_priv(k, c, i)
    return k.to_bytes(32, 'big')


def everyday_pubkey(seed: bytes, wallet: int, generation: int, context: str) -> bytes:
    c, k = everyday_branch(seed, wallet, generation)
    return xonly_pubkey(everyday_seckey_from_branch(c, k, context))


# -- several seeds ---------------------------------------------------------------

def key_set(pairs, threshold: int) -> bytes:
    """TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ... || curve_n || hash_n), m and n one byte
    each, over the slots in order.  `pairs` is n (32-byte x-only owner key, 32-byte hash-based owner key),
    1 <= n <= 15, and `threshold` m is 1 <= m <= n.  The account is named by the key set at sign-up, so it
    commits to the threshold too."""
    pairs = [(bytes(c), bytes(h)) for c, h in pairs]
    if not 1 <= len(pairs) <= SLOTS_MAX:
        raise ValueError(f'a key set holds 1 to {SLOTS_MAX} slots')
    if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= len(pairs):
        raise ValueError('the threshold is 1 to the number of slots')
    if any(len(c) != 32 or len(h) != 32 for c, h in pairs):
        raise ValueError('bad key in key set')
    return tagged_hash(KEYSET_TAG, bytes([threshold, len(pairs)]) + b''.join(c + h for c, h in pairs))


def everyday_combine(seckeys) -> bytes:
    """The everyday private key from the seeds' everyday keys for one context: with one seed that key
    itself, with more the integer TH("authority/v0/everyday-multi", k1 || ... || kn) modulo the curve order
    (refused if zero)."""
    seckeys = [bytes(k) for k in seckeys]
    if not 1 <= len(seckeys) <= SLOTS_MAX or any(len(k) != 32 for k in seckeys):
        raise ValueError(f'1 to {SLOTS_MAX} everyday keys')
    if len(seckeys) == 1:
        return seckeys[0]
    k = int.from_bytes(tagged_hash(EVERYDAY_MULTI_TAG, b''.join(seckeys)), 'big') % N
    if k == 0:
        raise ValueError('combined everyday key is zero')
    return k.to_bytes(32, 'big')


def everyday_seckey_from_branches(branches, context: str) -> bytes:
    """The everyday key for a context from one to 15 everyday branches [(chain code, private key)]."""
    return everyday_combine([everyday_seckey_from_branch(c, k, context) for c, k in branches])


def everyday_pubkey_from_seeds(seeds, wallet: int, generation: int, context: str) -> bytes:
    return xonly_pubkey(everyday_seckey_from_branches([everyday_branch(s, wallet, generation) for s in seeds],
                                                      context))


# -- replacing an everyday key ---------------------------------------------------

def replace_hash(context: str, generation: int, everyday_pk: bytes) -> bytes:
    """What the owner key signs to say: from now on, the everyday key for
    this context is everyday_pk, from generation g."""
    ctx = context.encode('ascii')
    if not 1 <= len(ctx) <= 64 or len(everyday_pk) != 32:
        raise ValueError('bad replacement')
    return tagged_hash(REPLACE_TAG, bytes([len(ctx)]) + ctx + _index(generation, 'generation').to_bytes(4, 'big')
                       + everyday_pk)
