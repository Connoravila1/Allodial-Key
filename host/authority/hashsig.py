"""Stateless hash-based signatures for owner keys: the quantum path.

Built from SHA-256 alone.  The structure is the familiar one for stateless
hash-based signatures (Winternitz one-time keys in a tree of trees, and a
few-time layer at the bottom picked by the message hash); the parameters,
encodings and hashes are this project's own.

Parameters, chosen for total time on a Jade-class device (signing plus
sending the signature over a 115200-baud link):
  N = 16      bytes per hash value (128-bit security)
  H = 21      total height of the tree of trees
  D = 7       layers, each a tree of 2^3 one-time keys
  K = 36, A = 6   few-time layer: 36 trees of 64 secrets
  W = 8       Winternitz parameter, so 46 chains per one-time key
At most 2^20 signatures per key keeps the few-time layer at >= 128 bits.

Every hash is one SHA-256 compression after a first block fixed per key
(PK.seed and a tag), the same trick that makes chain steps cheap.

Signatures are 9,536 bytes.  The message randomizer R is
H(device part || host entropy), the device part committed before the host
reveals its entropy, so neither side can steer which keys a signature uses
and the rest of the signature is fully determined: a host can check it
(anti-exfil), and a host cannot grind messages onto chosen keys.
"""

import hashlib
import struct

N, H, D, K, A, W = 16, 21, 7, 36, 6, 8
HP = H // D                     # height of each layer's tree
LOGW = 3
L1 = -(-8 * N // LOGW)          # 43 message chains
L2 = 3                          # checksum chains: max sum 43*7 = 301 < 8^3
L = L1 + L2                     # 46
SIG_LEN = N + K * (A + 1) * N + D * (L + HP) * N
PK_LEN = 2 * N
MAX_SIGNATURES = 2 ** 20

TAG = b'authority/v0/hashsig'
# address types
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)

assert HP * D == H and L1 * (W - 1) < W ** L2 and SIG_LEN == 9536


def _first_block(pk_seed: bytes) -> bytes:
    return (pk_seed + TAG).ljust(64, b'\0')


def adrs(layer=0, tree=0, typ=0, keypair=0, c=0, i=0) -> bytes:
    """22-byte address: layer, tree, type, key pair, chain or height, hash or index."""
    return struct.pack('>BQBIII', layer, tree, typ, keypair, c, i)


def _t(pk_seed: bytes, ad: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(_first_block(pk_seed) + ad + msg).digest()[:N]


def _prf(pk_seed: bytes, sk_seed: bytes, ad: bytes) -> bytes:
    return _t(pk_seed, ad, sk_seed)


def _tagged(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


# -- keys -------------------------------------------------------------------

class Key:
    """sk_seed, sk_prf and pk_seed from 32 secret bytes (a hardened BIP32 private key)."""

    def __init__(self, secret32: bytes):
        assert len(secret32) == 32
        self.sk_seed = _tagged('authority/v0/hashsig/sk', secret32)[:N]
        self.sk_prf = _tagged('authority/v0/hashsig/prf', secret32)[:N]
        self.pk_seed = _tagged('authority/v0/hashsig/pkseed', secret32)[:N]
        self.root = _tree_node(self.sk_seed, self.pk_seed, D - 1, 0, HP, 0)

    @property
    def public(self) -> bytes:
        return self.pk_seed + self.root


# -- Winternitz one-time keys ----------------------------------------------

def _digits(msg16: bytes) -> list:
    bits = int.from_bytes(msg16, 'big') << (L1 * LOGW - 8 * N)   # pad to 129 bits
    d = [(bits >> (LOGW * (L1 - 1 - i))) & (W - 1) for i in range(L1)]
    csum = sum(W - 1 - x for x in d)
    return d + [(csum >> (LOGW * (L2 - 1 - i))) & (W - 1) for i in range(L2)]


def _chain(pk_seed, x, start, steps, layer, tree, kp, c):
    for s in range(start, start + steps):
        x = _t(pk_seed, adrs(layer, tree, WOTS_HASH, kp, c, s), x)
    return x


def _wots_secret(sk_seed, pk_seed, layer, tree, kp, c):
    return _prf(pk_seed, sk_seed, adrs(layer, tree, WOTS_PRF, kp, c, 0))


def _wots_pk(sk_seed, pk_seed, layer, tree, kp):
    tips = b''.join(_chain(pk_seed, _wots_secret(sk_seed, pk_seed, layer, tree, kp, c), 0, W - 1, layer, tree, kp, c)
                    for c in range(L))
    return _t(pk_seed, adrs(layer, tree, WOTS_PK, kp), tips)


def _wots_sign(sk_seed, pk_seed, msg16, layer, tree, kp):
    return b''.join(_chain(pk_seed, _wots_secret(sk_seed, pk_seed, layer, tree, kp, c), 0, d, layer, tree, kp, c)
                    for c, d in enumerate(_digits(msg16)))


def _wots_pk_from_sig(pk_seed, sig, msg16, layer, tree, kp):
    tips = b''.join(_chain(pk_seed, sig[N * c:N * (c + 1)], d, W - 1 - d, layer, tree, kp, c)
                    for c, d in enumerate(_digits(msg16)))
    return _t(pk_seed, adrs(layer, tree, WOTS_PK, kp), tips)


# -- trees of one-time keys --------------------------------------------------

def _tree_node(sk_seed, pk_seed, layer, tree, height, index):
    if height == 0:
        return _wots_pk(sk_seed, pk_seed, layer, tree, index)
    left = _tree_node(sk_seed, pk_seed, layer, tree, height - 1, 2 * index)
    right = _tree_node(sk_seed, pk_seed, layer, tree, height - 1, 2 * index + 1)
    return _t(pk_seed, adrs(layer, tree, TREE, 0, height, index), left + right)


def _auth_path(sk_seed, pk_seed, layer, tree, leaf):
    return b''.join(_tree_node(sk_seed, pk_seed, layer, tree, h, (leaf >> h) ^ 1) for h in range(HP))


def _root_from_path(pk_seed, node, path, layer, tree, leaf, typ=TREE, kp=0, offset=0):
    idx = leaf
    for h in range(len(path) // N):
        sib = path[N * h:N * (h + 1)]
        pair = node + sib if (idx & 1) == 0 else sib + node
        idx >>= 1
        node = _t(pk_seed, adrs(layer, tree, typ, kp, h + 1, idx + (offset >> (h + 1))), pair)
    return node


# -- few-time layer ------------------------------------------------------------

def _fors_secret(sk_seed, pk_seed, tree, kp, i):
    return _prf(pk_seed, sk_seed, adrs(0, tree, FORS_PRF, kp, 0, i))


def _fors_node(sk_seed, pk_seed, tree, kp, height, index):
    if height == 0:
        s = _fors_secret(sk_seed, pk_seed, tree, kp, index)
        return _t(pk_seed, adrs(0, tree, FORS_TREE, kp, 0, index), s)
    left = _fors_node(sk_seed, pk_seed, tree, kp, height - 1, 2 * index)
    right = _fors_node(sk_seed, pk_seed, tree, kp, height - 1, 2 * index + 1)
    return _t(pk_seed, adrs(0, tree, FORS_TREE, kp, height, index), left + right)


def _fors_indices(md: bytes) -> list:
    v = int.from_bytes(md, 'big')
    return [(v >> (A * (K - 1 - i))) & ((1 << A) - 1) for i in range(K)]


def _fors_sign(sk_seed, pk_seed, md, tree, kp):
    out = b''
    for t, leaf in enumerate(_fors_indices(md)):
        idx = (t << A) + leaf
        out += _fors_secret(sk_seed, pk_seed, tree, kp, idx)
        out += b''.join(_fors_node(sk_seed, pk_seed, tree, kp, h, ((idx >> h) ^ 1)) for h in range(A))
    return out


def _fors_pk_from_sig(pk_seed, sig, md, tree, kp):
    roots = b''
    for t, leaf in enumerate(_fors_indices(md)):
        part = sig[t * (A + 1) * N:(t + 1) * (A + 1) * N]
        idx = (t << A) + leaf
        node = _t(pk_seed, adrs(0, tree, FORS_TREE, kp, 0, idx), part[:N])
        for h in range(A):
            sib = part[N * (h + 1):N * (h + 2)]
            node = _t(pk_seed, adrs(0, tree, FORS_TREE, kp, h + 1, idx >> (h + 1)),
                      node + sib if ((idx >> h) & 1) == 0 else sib + node)
        roots += node
    return _t(pk_seed, adrs(0, tree, FORS_ROOTS, kp), roots)


# -- message -------------------------------------------------------------------

FORS_BYTES = (K * A + 7) // 8           # 27


def _h_msg(r: bytes, pk: bytes, msg: bytes):
    """Few-time digest, bottom tree index and leaf index from R and the message."""
    out = _tagged('authority/v0/hashsig/msg', r + pk + msg)
    md = out[:FORS_BYTES]
    rest = int.from_bytes(out[FORS_BYTES:FORS_BYTES + 3], 'big')
    leaf = rest & ((1 << HP) - 1)
    tree = (rest >> HP) & ((1 << (H - HP)) - 1)
    return md, tree, leaf


def device_part(key: Key, msg: bytes, host_commitment: bytes) -> bytes:
    """The device's contribution to R, fixed before it sees the host's entropy."""
    return _tagged('authority/v0/hashsig/rdev', key.sk_prf + host_commitment + msg)[:N]


def randomizer(rdev: bytes, host_entropy: bytes) -> bytes:
    return _tagged('authority/v0/hashsig/r', rdev + host_entropy)[:N]


def sign(key: Key, msg: bytes, r: bytes) -> bytes:
    """Signature on msg with randomizer r (16 bytes).  Fully determined by key, msg and r."""
    assert len(r) == N
    md, tree, leaf = _h_msg(r, key.public, msg)
    sig = r + _fors_sign(key.sk_seed, key.pk_seed, md, tree, leaf)
    node = _fors_pk_from_sig(key.pk_seed, sig[N:], md, tree, leaf)
    for layer in range(D):
        sig += _wots_sign(key.sk_seed, key.pk_seed, node, layer, tree, leaf)
        sig += _auth_path(key.sk_seed, key.pk_seed, layer, tree, leaf)
        node = _tree_node(key.sk_seed, key.pk_seed, layer, tree, HP, 0)
        leaf, tree = tree & ((1 << HP) - 1), tree >> HP
    assert len(sig) == SIG_LEN
    return sig


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if not all(isinstance(v, (bytes, bytearray)) for v in (pk, msg, sig)):
        return False
    pk, msg, sig = bytes(pk), bytes(msg), bytes(sig)
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return False
    pk_seed, root = pk[:N], pk[N:]
    r = sig[:N]
    md, tree, leaf = _h_msg(r, pk, msg)
    pos = N
    node = _fors_pk_from_sig(pk_seed, sig[pos:pos + K * (A + 1) * N], md, tree, leaf)
    pos += K * (A + 1) * N
    for layer in range(D):
        wsig = sig[pos:pos + L * N]
        path = sig[pos + L * N:pos + (L + HP) * N]
        pos += (L + HP) * N
        node = _wots_pk_from_sig(pk_seed, wsig, node, layer, tree, leaf)
        node = _root_from_path(pk_seed, node, path, layer, tree, leaf)
        leaf, tree = tree & ((1 << HP) - 1), tree >> HP
    return node == root
