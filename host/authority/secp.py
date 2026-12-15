"""secp256k1, BIP340 Schnorr signatures, and the Schnorr anti-exfil protocol.

Plain Python, written for clarity, not speed and not side-channel
resistance: use it to verify, and for test or software keys only.
The device holds the real keys.
"""

import hashlib
import hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


# Points are (x, y) tuples, None is infinity.  Jacobian coordinates inside.

def _to_jac(p):
    return None if p is None else (p[0], p[1], 1)


def _from_jac(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _jdouble(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * pow(y, 4, P)) % P
    z3 = 2 * y * z % P
    return (x3, y3, z3)


def _jadd(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _jdouble(p) if s1 == s2 else None
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    x3 = (r * r - h3 - 2 * u1 * h2) % P
    y3 = (r * (u1 * h2 - x3) - s1 * h3) % P
    z3 = h * z1 * z2 % P
    return (x3, y3, z3)


def point_add(p, q):
    return _from_jac(_jadd(_to_jac(p), _to_jac(q)))


def point_mul(p, k: int):
    r = None
    a = _to_jac(p)
    k %= N
    while k:
        if k & 1:
            r = _jadd(r, a)
        a = _jdouble(a)
        k >>= 1
    return _from_jac(r)


def point_neg(p):
    return None if p is None else (p[0], (-p[1]) % P)


def is_on_curve(p) -> bool:
    return p is not None and (p[1] * p[1] - p[0] ** 3 - 7) % P == 0


def lift_x(x: int):
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else P - y)


def xbytes(p) -> bytes:
    return p[0].to_bytes(32, 'big')


def ser_compressed(p) -> bytes:
    return bytes([2 + (p[1] & 1)]) + xbytes(p)


def parse_compressed(b: bytes):
    if len(b) != 33 or b[0] not in (2, 3):
        raise ValueError('bad compressed point')
    pt = lift_x(int.from_bytes(b[1:], 'big'))
    if pt is None:
        raise ValueError('point not on curve')
    if (pt[1] & 1) != (b[0] & 1):
        pt = point_neg(pt)
    return pt


def int_from(b: bytes) -> int:
    return int.from_bytes(b, 'big')


def xonly_pubkey(seckey: bytes) -> bytes:
    d = int_from(seckey)
    if not 0 < d < N:
        raise ValueError('bad secret key')
    return xbytes(point_mul(G, d))


def is_xonly_pubkey(pk: bytes) -> bool:
    return len(pk) == 32 and lift_x(int_from(pk)) is not None


def _bip340_nonce(d: int, pk: bytes, msg: bytes, aux: bytes) -> int:
    t = (d ^ int_from(tagged_hash('BIP0340/aux', aux))).to_bytes(32, 'big')
    return int_from(tagged_hash('BIP0340/nonce', t + pk + msg)) % N


def _challenge(rx: bytes, pk: bytes, msg: bytes) -> int:
    return int_from(tagged_hash('BIP0340/challenge', rx + pk + msg)) % N


def _signing_key(seckey: bytes):
    d0 = int_from(seckey)
    if not 0 < d0 < N:
        raise ValueError('bad secret key')
    pt = point_mul(G, d0)
    d = d0 if pt[1] % 2 == 0 else N - d0
    return d, xbytes(pt)


def _finish_sign(d: int, pk: bytes, msg: bytes, k0: int) -> bytes:
    if k0 == 0:
        raise ValueError('nonce is zero')
    r = point_mul(G, k0)
    k = k0 if r[1] % 2 == 0 else N - k0
    e = _challenge(xbytes(r), pk, msg)
    sig = xbytes(r) + ((k + e * d) % N).to_bytes(32, 'big')
    if not schnorr_verify(msg, pk, sig):
        raise RuntimeError('signature failed to verify')
    return sig


def schnorr_sign(msg: bytes, seckey: bytes, aux: bytes) -> bytes:
    if len(aux) != 32:
        raise ValueError('aux must be 32 bytes')
    d, pk = _signing_key(seckey)
    return _finish_sign(d, pk, msg, _bip340_nonce(d, pk, msg, aux))


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pt = lift_x(int_from(pubkey))
    r, s = int_from(sig[:32]), int_from(sig[32:])
    if pt is None or r >= P or s >= N:
        return False
    e = _challenge(sig[:32], pubkey, msg)
    R = point_add(point_mul(G, s), point_neg(point_mul(pt, e)))
    return R is not None and R[1] % 2 == 0 and R[0] == r


# Anti-exfil signing: the BIP340 part of the Avila Labs anti-exfil standard
# (bip-anti-exfil.md, version 0.21.0).
#   1. host picks entropy rho, sends hc = H_data(rho)
#   2. device replies with R0 = k0*G, where
#        t0 = d xor H("BIP0340/aux", hc)
#        k0 = H("s2c/schnorr/nonce", t0 || pk || m || hc) mod n
#   3. host reveals rho; device signs with k' = k0 + H_point(R0 || rho)
#   4. host checks the signature's R is R0 + H_point(R0 || rho)*G
# A signer cannot pick its nonce freely, so it cannot hide data in it.
# The nonce tag differs from BIP340's, so no ordinary BIP340 signing call can
# reproduce k0 even if a host passes hc as its auxiliary data.

S2C_DATA_TAG = 's2c/schnorr/data'
S2C_POINT_TAG = 's2c/schnorr/point'
S2C_NONCE_TAG = 's2c/schnorr/nonce'


def _ae_k0(d: int, pk: bytes, msg: bytes, hc: bytes) -> int:
    t0 = (d ^ int_from(tagged_hash('BIP0340/aux', hc))).to_bytes(32, 'big')
    k0 = int_from(tagged_hash(S2C_NONCE_TAG, t0 + pk + msg + hc)) % N
    if k0 == 0:
        raise ValueError('nonce is zero')
    return k0


def ae_host_commit(rho: bytes) -> bytes:
    if len(rho) != 32:
        raise ValueError('entropy must be 32 bytes')
    return tagged_hash(S2C_DATA_TAG, rho)


def _s2c_tweak(r0, rho: bytes) -> int:
    t = int_from(tagged_hash(S2C_POINT_TAG, ser_compressed(r0) + rho))
    if t >= N:
        raise ValueError('tweak out of range')
    return t


def ae_signer_commit(msg: bytes, seckey: bytes, host_commitment: bytes) -> bytes:
    """Reference signer step 2 (used for software keys and to cross-check the device)."""
    if len(host_commitment) != 32:
        raise ValueError('commitment must be 32 bytes')
    d, pk = _signing_key(seckey)
    return ser_compressed(point_mul(G, _ae_k0(d, pk, msg, host_commitment)))


def ae_sign(msg: bytes, seckey: bytes, rho: bytes) -> bytes:
    """Reference signer step 3."""
    d, pk = _signing_key(seckey)
    k0 = _ae_k0(d, pk, msg, ae_host_commit(rho))
    r0 = point_mul(G, k0)
    sig = _finish_sign(d, pk, msg, (k0 + _s2c_tweak(r0, rho)) % N)
    if not ae_host_verify(msg, pk, sig, rho, ser_compressed(r0)):
        raise RuntimeError('anti-exfil self-check failed')
    return sig


def ae_host_verify(msg: bytes, pubkey: bytes, sig: bytes, rho: bytes, signer_commitment: bytes) -> bool:
    """Host step 5: R0 parses, t < n, W = R0 + t*G is not infinity, x(W) is the
    signature's r, and the signature is valid BIP340.  (Not constant time: the
    standard asks hosts to compute t*G in constant time; this reference does not.)"""
    if len(sig) != 64 or len(rho) != 32:
        return False
    try:
        r0 = parse_compressed(signer_commitment)
        w = point_add(r0, point_mul(G, _s2c_tweak(r0, rho)))
    except ValueError:
        return False
    if w is None or xbytes(w) != sig[:32]:
        return False
    return schnorr_verify(msg, pubkey, sig)


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()
