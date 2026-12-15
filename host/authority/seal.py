"""Memory without a referee: a key log anchored by Bitcoin single-use seals.

PROTOTYPE.  Seal keys are held in software here; on the device they would be
derived from the seed and the device would show each update before signing
the spend.

Each record says what changed (grants revoked, context keys rotated) and
names the key of the seal that carries it.  Seal n is a taproot output whose
key commits to record n:

    Q_n = P_n + int(tagged_hash("TapTweak", x(P_n) || id(record_n))) * G

To publish record n+1, the owner spends seal n (a key-path spend only P_n's
holder can make) in a transaction whose first output is seal n+1.  On chain
this is an ordinary taproot payment.  A verifier that knows record n and the
outpoint of seal n:

  * seal n unspent   -> record n is current (as of the chain tip)
  * seal n spent     -> the owner must supply record n+1; it is accepted only
                        if the spending transaction's first output is
                        Q_{n+1} for it and it names record n as its parent.
                        Otherwise the verifier freezes: nothing from this
                        owner is honoured until a matching record appears.

Bitcoin lets an output be spent once, so the history cannot fork, and nobody
but the seal key's holder can extend it.  Nobody keeps the list.
"""

import hashlib
import json
import os
import struct
import subprocess
import time
import urllib.request
from base64 import b64encode
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import cbor
from .secp import G, N, int_from, lift_x, point_add, point_mul, schnorr_sign, schnorr_verify, tagged_hash, xbytes, \
    xonly_pubkey

RECORD_TAG = 'authority/v0/seal-record'
CONTEXT_TAG = 'authority/v0/seal-context'


class SealError(Exception):
    pass


# ---- records -------------------------------------------------------------

@dataclass
class Record:
    seq: int
    seal_key: bytes  # x-only P_n
    prev: Optional[bytes] = None  # id of record n-1
    revoked: List[bytes] = field(default_factory=list)  # grant ids
    rotations: List[Tuple[bytes, int, bytes]] = field(default_factory=list)  # (context hash, new index, new key)

    def encode(self) -> bytes:
        m = {0: 3, 1: self.seq, 2: self.seal_key}
        if self.prev is not None:
            m[3] = self.prev
        if self.revoked:
            m[4] = sorted(self.revoked)
        if self.rotations:
            m[5] = [[c, i, k] for c, i, k in sorted(self.rotations)]
        return cbor.encode(m)

    @property
    def id(self) -> bytes:
        return tagged_hash(RECORD_TAG, self.encode())

    @classmethod
    def decode(cls, data: bytes) -> 'Record':
        m = cbor.decode(data)
        if not isinstance(m, dict) or m.get(0) != 3 or not {1, 2} <= set(m) or set(m) - {0, 1, 2, 3, 4, 5}:
            raise SealError('not a seal record')

        def is_int(v, hi):
            return type(v) is int and 0 <= v <= hi

        def is_b32(v):
            return type(v) is bytes and len(v) == 32

        seq, key, prev = m[1], m[2], m.get(3)
        revoked, rotations = m.get(4, []), m.get(5, [])
        if not is_int(seq, 2**32 - 1) or not is_b32(key) or (prev is not None and not is_b32(prev)):
            raise SealError('bad record')
        if (seq == 0) != (prev is None):
            raise SealError('only the first record has no parent')
        if type(revoked) is not list or not all(is_b32(x) for x in revoked):
            raise SealError('bad revocation list')
        if type(rotations) is not list or not all(
                type(x) is list and len(x) == 3 and is_b32(x[0]) and is_int(x[1], 2**31 - 1) and is_b32(x[2])
                for x in rotations):
            raise SealError('bad rotation list')
        r = cls(seq=seq, seal_key=key, prev=prev, revoked=list(revoked), rotations=[tuple(x) for x in rotations])
        if r.encode() != data:
            raise SealError('record not canonical')
        if lift_x(int_from(key)) is None:
            raise SealError('seal key not on the curve')
        return r


def context_hash(context: str) -> bytes:
    return tagged_hash(CONTEXT_TAG, context.encode())


# ---- taproot ---------------------------------------------------------------

def taptweak(pubkey: bytes, commitment: bytes) -> int:
    t = int_from(tagged_hash('TapTweak', pubkey + commitment))
    if t >= N:
        raise SealError('tweak out of range')
    return t


def output_key(pubkey: bytes, commitment: bytes) -> bytes:
    p = lift_x(int_from(pubkey))
    if p is None:
        raise SealError('bad seal key')
    q = point_add(p, point_mul(G, taptweak(pubkey, commitment)))
    return xbytes(q)


def tweaked_seckey(seckey: bytes, commitment: bytes) -> bytes:
    d = int_from(seckey)
    p = point_mul(G, d)
    if p[1] % 2:
        d = N - d
    return ((d + taptweak(xbytes(p), commitment)) % N).to_bytes(32, 'big')


def p2tr_script(xkey: bytes) -> bytes:
    return b'\x51\x20' + xkey


# bech32m (BIP350), for regtest/testnet/mainnet addresses
_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def p2tr_address(xkey: bytes, hrp: str = 'bcrt') -> str:
    data = [1]
    acc = bits = 0
    for b in xkey:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = _polymod(hrp_exp + data + [0] * 6) ^ 0x2bc830a3
    return hrp + '1' + ''.join(_CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


# ---- transactions ------------------------------------------------------------

def _ser_compact(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)


def _sha(b):
    return hashlib.sha256(b).digest()


def spend_seal(prev_txid: str, prev_vout: int, prev_value: int, prev_script: bytes, seckey: bytes,
               commitment: bytes, outputs: List[Tuple[int, bytes]]) -> bytes:
    """One taproot key-path input (the seal), outputs [(sats, script)], BIP341 SIGHASH_DEFAULT."""
    txid_le = bytes.fromhex(prev_txid)[::-1]
    version, locktime, sequence = 2, 0, 0xfffffffd
    outpoint = txid_le + struct.pack('<I', prev_vout)
    ser_outs = b''.join(struct.pack('<q', v) + _ser_compact(len(s)) + s for v, s in outputs)
    sigmsg = (b'\x00' + b'\x00' + struct.pack('<i', version) + struct.pack('<I', locktime)
              + _sha(outpoint) + _sha(struct.pack('<q', prev_value))
              + _sha(_ser_compact(len(prev_script)) + prev_script)
              + _sha(struct.pack('<I', sequence)) + _sha(ser_outs)
              + b'\x00' + struct.pack('<I', 0))
    sighash = tagged_hash('TapSighash', sigmsg)
    tsk = tweaked_seckey(seckey, commitment)
    sig = schnorr_sign(sighash, tsk, os.urandom(32))
    if not schnorr_verify(sighash, xonly_pubkey(tsk), sig) or p2tr_script(xonly_pubkey(tsk)) != prev_script:
        raise SealError('seal key does not match the seal')
    return (struct.pack('<i', version) + b'\x00\x01' + b'\x01' + outpoint + b'\x00' + struct.pack('<I', sequence)
            + _ser_compact(len(outputs)) + ser_outs + b'\x01' + b'\x40' + sig + struct.pack('<I', locktime))


# ---- owner and verifier ----------------------------------------------------------

class Owner:
    """Holds the seal keys (software, for the prototype) and the record history."""

    def __init__(self, seal_seckey_fn):
        self.seckey = seal_seckey_fn  # n -> 32-byte secret for seal n
        self.records: List[Record] = []
        self.outpoints: List[Tuple[str, int, int]] = []  # (txid, vout, sats)

    def genesis(self) -> Record:
        r = Record(seq=0, seal_key=xonly_pubkey(self.seckey(0)))
        self.records = [r]
        return r

    def seal_address(self, hrp='bcrt') -> str:
        r = self.records[-1]
        return p2tr_address(output_key(r.seal_key, r.id), hrp)

    def update(self, revoked=(), rotations=(), fee=500) -> Tuple[Record, bytes]:
        cur = self.records[-1]
        txid, vout, value = self.outpoints[-1]
        nxt = Record(seq=cur.seq + 1, seal_key=xonly_pubkey(self.seckey(cur.seq + 1)), prev=cur.id,
                     revoked=list(revoked), rotations=list(rotations))
        out_script = p2tr_script(output_key(nxt.seal_key, nxt.id))
        tx = spend_seal(txid, vout, value, p2tr_script(output_key(cur.seal_key, cur.id)), self.seckey(cur.seq),
                        cur.id, [(value - fee, out_script)])
        self.records.append(nxt)
        return nxt, tx


class Chain:
    """What a verifier needs from Bitcoin: is an outpoint spent, and by what."""

    def __init__(self, rpc):
        self.rpc = rpc

    def unspent(self, txid, vout) -> bool:
        return self.rpc('gettxout', [txid, vout, True]) is not None

    def find_spender(self, txid, vout, from_height):
        tip = self.rpc('getblockcount')
        for h in range(from_height, tip + 1):
            blk = self.rpc('getblock', [self.rpc('getblockhash', [h]), 2])
            for tx in blk['tx']:
                for vin in tx.get('vin', []):
                    if vin.get('txid') == txid and vin.get('vout') == vout:
                        return tx, h
        mp = self.rpc('getrawmempool')
        for t in mp:
            tx = self.rpc('getrawtransaction', [t, True])
            for vin in tx.get('vin', []):
                if vin.get('txid') == txid and vin.get('vout') == vout:
                    return tx, None
        return None, None


@dataclass
class SealState:
    record: Record
    outpoint: Tuple[str, int]
    height: int  # block height from which to search for the spend
    frozen: Optional[str] = None
    pending: bool = False
    revoked: set = field(default_factory=set)
    rotations: dict = field(default_factory=dict)  # context hash -> (index, key)

    def follow(self, chain: Chain, records_by_prev, min_conf=1):
        """Advance as far as the chain and the supplied records allow.

        records_by_prev: id of record n -> bytes of record n+1 (from the owner).
        Returns the number of steps taken."""
        steps = 0
        while not self.frozen:
            txid, vout = self.outpoint
            if chain.unspent(txid, vout):
                return steps
            tx, h = chain.find_spender(txid, vout, self.height)
            if tx is None:
                # Not unspent, yet no spend found: a wrong outpoint, a pruned or
                # lagging node.  Fail closed.
                self.frozen = 'seal is not unspent but its spend cannot be found'
                return steps
            if h is None or chain.rpc('getblockcount') - h + 1 < min_conf:
                self.pending = True  # an update is on its way; until it confirms the current record stands
                return steps
            self.pending = False
            nxt_bytes = records_by_prev(self.record.id)
            if nxt_bytes is None:
                self.frozen = 'seal spent but no record supplied'
                return steps
            try:
                nxt = Record.decode(nxt_bytes)
                want = p2tr_script(output_key(nxt.seal_key, nxt.id)).hex()
            except Exception as e:
                self.frozen = f'bad record: {e}'
                return steps
            outs = tx['vout']
            if not outs or outs[0]['scriptPubKey']['hex'] != want:
                self.frozen = 'record does not match the seal spend'
                return steps
            if nxt.prev != self.record.id or nxt.seq != self.record.seq + 1:
                self.frozen = 'record does not follow the current record'
                return steps
            self.record = nxt
            self.outpoint = (tx['txid'], 0)
            self.height = h
            self.revoked.update(nxt.revoked)
            for c, i, k in nxt.rotations:
                self.rotations[c] = (i, k)
            steps += 1
        return steps


# ---- a private regtest node --------------------------------------------------------

class Regtest:
    """bitcoind -regtest in its own data directory and ports; stopped on close."""

    def __init__(self, bindir, datadir, rpcport=18944, p2pport=18943):
        self.bindir, self.datadir, self.rpcport = bindir, datadir, rpcport
        os.makedirs(datadir, exist_ok=True)
        self.auth = b64encode(b'seal:seal-test').decode()
        conf = (f'regtest=1\nserver=1\nrpcuser=seal\nrpcpassword=seal-test\nfallbackfee=0.0001\n'
                f'[regtest]\nrpcport={rpcport}\nport={p2pport}\nrpcbind=127.0.0.1\nrpcallowip=127.0.0.1\n'
                f'listen=0\ndnsseed=0\ntxindex=0\n')
        with open(os.path.join(datadir, 'bitcoin.conf'), 'w') as f:
            f.write(conf)
        self.proc = subprocess.Popen([os.path.join(bindir, 'bitcoind'), f'-datadir={datadir}'],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.rpc('getblockcount')
                break
            except Exception:
                time.sleep(0.2)
        else:
            self.close()
            raise SealError('bitcoind did not start')

    def rpc(self, method, params=(), wallet=None):
        url = f'http://127.0.0.1:{self.rpcport}/' + (f'wallet/{wallet}' if wallet else '')
        req = urllib.request.Request(url, data=json.dumps({'id': 1, 'method': method, 'params': list(params)}).encode(),
                                     headers={'Authorization': f'Basic {self.auth}', 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=60) as f:
                r = json.load(f)
        except urllib.error.HTTPError as e:
            r = json.load(e)
        if r.get('error'):
            raise SealError(f"{method}: {r['error'].get('message')}")
        return r['result']

    def close(self):
        if self.proc.poll() is None:
            try:
                self.rpc('stop')
                self.proc.wait(30)
            except Exception:
                self.proc.terminate()
                self.proc.wait(30)
