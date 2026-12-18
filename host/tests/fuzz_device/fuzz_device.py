"""Structure-aware fuzzing of the device's authority_* messages (libjade daemon, QEMU or hardware).

  DEVICE=tcp:127.0.0.1:30133 python3 -m tests.fuzz_device.fuzz_device --seconds 600 --seed 1

Needs a debug build.  Starts from valid requests and mutates them: wrong types,
missing and extra fields, boundary integers, huge or non-UTF-8 text, nested
CBOR, and out-of-order messages inside the sign exchange and the holder
exchange.  Properties checked:

  - the device never dies or goes silent (30 s per request, then a finding);
  - every request gets a result or an error;
  - a request that breaks the rules (see the 'ok_*' oracles below, written
    from docs/DESIGN.md and not from the firmware) never gets a result;
  - results to valid requests match the reference key tree;
  - one host commitment and hash never yield two different signatures, nor two entropies; reusing a commitment
    for a second hash (the device is stateless and cannot refuse) must still give fresh nonces/randomizers;
  - a holder answer unlocks only when it is exactly the recorded id and secret,
    and a refused answer costs no PIN attempt.

Deterministic per seed (the request stream; the device's own randomness is not).
The device's state is left as a loaded test seed.  Findings are printed with
a reproducer (the raw request bytes in hex) and returned from run().
"""
import argparse
import os
import random
import socket
import sys
import tempfile
import time

from authority import cbor
from authority import keys as K
from authority.device import Device
from authority.holder_store import HolderFile
from authority.secp import ae_host_commit, ae_host_verify, xonly_pubkey

MNEMONIC = 'abandon ' * 11 + 'about'
SEED = K.bip39_seed(MNEMONIC)
TIMEOUT = 30
MAXI = 2**31 - 1
GENERATION_MAX = 1023           # the most the device signs or gives for a generation
CTX_CHARS = set('abcdefghijklmnopqrstuvwxyz0123456789._:/@-')
HASH_PARTS = 5  # (9536 + 2047) // 2048


class Raw(bytes):
    """Bytes put on the wire as they are (already CBOR)."""


class BadText(bytes):
    """A text string (major type 3) whose bytes are not necessarily UTF-8."""


def enc(o):
    if isinstance(o, Raw):
        return bytes(o)
    if isinstance(o, BadText):
        return cbor._head(3, len(o)) + bytes(o)
    if isinstance(o, dict):  # keys kept in the order given, duplicates allowed
        return cbor._head(5, len(o)) + b''.join(enc(k) + enc(v) for k, v in o.items())
    if isinstance(o, list):
        return cbor._head(4, len(o)) + b''.join(enc(x) for x in o)
    return cbor.encode(o)


class DictList(list):
    """A map with repeated keys: items are (key, value) pairs."""


_enc = enc


def enc(o):  # noqa: F811
    if isinstance(o, DictList):
        return cbor._head(5, len(o)) + b''.join(_enc(k) + _enc(v) for k, v in o)
    return _enc(o)


class Finding:
    def __init__(self, kind, detail, repro=b''):
        self.kind, self.detail, self.repro = kind, detail, bytes(repro)

    def __repr__(self):
        return f'FINDING {self.kind}: {self.detail}' + (f'\n  request: {self.repro.hex()}' if self.repro else '')


class Findings:
    def __init__(self):
        self.items = []

    def add(self, kind, detail, repro=b''):
        self.items.append(Finding(kind, detail, repro))
        print(self.items[-1], flush=True)


# -- oracles: True (must be accepted if displayable), False (must be refused), None (unknown) ---------------

def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def ok_index(params, name, required, hi=MAXI):
    v = params.get(name)
    if isinstance(v, (Raw, DictList)):
        return None
    if v is None:
        return not required
    return is_int(v) and 0 <= v <= hi


def ok_context(v):
    if isinstance(v, (Raw, DictList)):
        return None
    return isinstance(v, str) and 1 <= len(v) <= 64 and all(c in CTX_CHARS for c in v)


def ok_message(v):
    if isinstance(v, (Raw, DictList)):
        return None
    if not (isinstance(v, str) and 1 <= len(v) <= 512):
        return False
    return (all(0x20 <= ord(c) <= 0x7e for c in v) and v[0] != ' ' and v[-1] != ' ' and '  ' not in v
            and not any(v == w or v.startswith(w + ' ') for w in ('sign up', 'sign in', 'contact', 'chain')))


def ok_bytes(v, n):
    if isinstance(v, (Raw, DictList)):
        return None
    return isinstance(v, bytes) and not isinstance(v, BadText) and len(v) == n


def all_ok(*xs):
    if any(x is False for x in xs):
        return False
    return None if any(x is None for x in xs) else True


def ok_old(method, p):
    """'old' names old seeds, and the device under test holds none: only nothing, an empty list (the signing
    requests) or false (the key) is fine"""
    v = p.get('old')
    if isinstance(v, (Raw, DictList)):
        return None
    if v is None:
        return True
    return v is False if method == 'authority_get_pubkey' else v == []


def ok_request(method, p):
    """Whether the request obeys the rules (docs/DESIGN.md); None when the wire form is not a plain value.
    Only the fields the method reads count: others are ignored."""
    if not isinstance(p, dict):
        return False
    w = ok_index(p, 'wallet', False)
    if method == 'authority_get_watchonly':
        return w
    if method == 'authority_get_everyday':
        return all_ok(w, ok_index(p, 'generation', True, GENERATION_MAX))
    ctx = ok_context(p.get('context'))
    old = ok_old(method, p)
    if method == 'authority_get_pubkey':
        return all_ok(w, ctx, old)
    c = ok_bytes(p.get('ae_host_commitment'), 32)
    if method == 'authority_sign':
        return all_ok(w, ctx, ok_message(p.get('message')), c, old)
    if method == 'authority_replace':
        return all_ok(w, ctx, ok_index(p, 'generation', True, GENERATION_MAX), c, old)
    raise ValueError(method)


# -- values -----------------------------------------------------------------------------------------

def wild(rng, size_hint=16):
    """A value of a random wrong kind."""
    pool = [
        None, True, False, 0, 1, -1, -2**31, 2**31 - 1, 2**31, 2**32 - 1, 2**32, 2**63, 2**64 - 1, -2**63,
        b'', b'\0', bytes(32), b'\xff' * 32, b'\xff' * 33, b'a' * 31, b'x' * 4096,
        '', 'a', 'x' * 65, 'x' * 512, 'x' * 513, 'A', 'a b', 'a\0b', '\0', 'é', '‮', '\U0001f600', ' ',
        '\n', 'a.b ', ' a', 'a  b', 'x' * 100000,
        [], [1], [[[[[[[[1]]]]]]]], {}, {'a': 1}, {'a': {'a': {'a': {}}}}, [None] * 300,
        Raw(b'\xf9\x00\x00'), Raw(b'\xfb\x40\x09\x21\xfb\x54\x44\x2d\x18'), Raw(b'\xfa\x7f\x80\x00\x00'),
        Raw(b'\x1b\xff\xff\xff\xff\xff\xff\xff\xff'), Raw(b'\x3b\xff\xff\xff\xff\xff\xff\xff\xff'),
        Raw(b'\xc2\x41\x01'), Raw(b'\xc1\x1a\x00\x00\x00\x01'), Raw(b'\xd8\x18\x41\x01'),
        Raw(b'\x5f\x41a\xff'), Raw(b'\x7f\x61a\xff'), Raw(b'\x9f\x01\xff'), Raw(b'\xbf\x61a\x01\xff'),
        Raw(b'\xf7'), Raw(b'\xf0'),  # (a lone break code is malformed: the framing drops it, upstream's business)

        # a declared length that the data does not reach would only make any CBOR reader wait for more: not used
        Raw(b'\x59\x00\x20' + bytes(32)), Raw(b'\x78\x20' + b'a' * 32),
        BadText(b'\xff\xfe'), BadText(b'a\xc3'), BadText(b'\xc0\x80'), BadText(b'\xed\xa0\x80'),
        BadText(b'ab\0cd'),
    ]
    k = rng.random()
    if k < 0.7:
        return rng.choice(pool)
    if k < 0.8:
        return rng.randbytes(rng.choice([0, 1, 15, 16, 31, 32, 33, 64, 2048]))
    if k < 0.9:
        return ''.join(rng.choice('abz09._:/@-A \x01\x7f\x7e~') for _ in range(rng.choice([1, 5, 63, 64, 65, 511, 512, 513])))
    return rng.choice([-1, 0, 1, 2**31 - 2, 2**31 - 1, 2**31, 2**32 - 1, rng.getrandbits(40), -rng.getrandbits(8)])


def mutate(rng, params):
    """Mutations of a valid params dict (several at once now and then)."""
    p = dict(params)
    for _ in range(rng.choice([0, 1, 1, 1, 2, 3])):
        what = rng.random()
        keys = list(p) or ['context']
        if what < 0.35:
            p[rng.choice(keys)] = wild(rng)
        elif what < 0.55:
            p.pop(rng.choice(keys), None)
        elif what < 0.75:
            p[rng.choice(['wallet', 'generation', 'context', 'message', 'ae_host_commitment', 'ae_host_entropy',
                          'part', 'id', 'secret', 'extra', 'ids', 'stored', 'old', ''])] = wild(rng)
        elif what < 0.85:
            k = rng.choice(keys)
            v = p.get(k)
            if isinstance(v, (bytes, str)) and v:  # near miss: flip or cut one byte
                i = rng.randrange(len(v))
                if isinstance(v, bytes):
                    p[k] = v[:i] + bytes([v[i] ^ 1 << rng.randrange(8)]) + v[i + 1:] if rng.random() < .6 else v[:i]
                else:
                    p[k] = v[:i] + rng.choice(' A\x01é\0') + v[i + 1:] if rng.random() < .6 else v[:i]
        elif what < 0.93:
            k = rng.choice(keys)
            p[k] = [p.get(k)] if rng.random() < .5 else {'v': p.get(k)}
        else:
            return wild(rng)  # params not a map at all
    return p


class Dead(Exception):
    pass


class Fuzzer:
    def __init__(self, spec, seed, dev=None):
        self.rng = random.Random(seed)
        self.spec = spec
        self.findings = Findings()
        self.stats = {}
        self.dev = None
        self.rid = 0
        self.last = b''
        self.sig_by_commit = {}  # host commitment -> (id, entropy, ae signature, hash signature)
        if dev:  # the daemon serves one connection at a time: share it
            self.dev = dev
        else:
            self.connect()

    def count(self, k, n=1):
        self.stats[k] = self.stats.get(k, 0) + n

    # -- wire ---------------------------------------------------------------------------------------

    def connect(self):
        kind, _, rest = self.spec.partition(':')
        assert kind == 'tcp', self.spec
        host, _, port = rest.rpartition(':')
        for _ in range(20):
            try:
                self.dev = Device.tcp(host or '127.0.0.1', int(port))
                self.dev.version_info()
                return
            except (OSError, TimeoutError, ConnectionError):
                time.sleep(0.5)
        raise Dead('no device')

    def send(self, method, params, has_params=True):
        self.rid += 1
        rid = str(self.rid)
        body = [('id', rid), ('method', method)] + ([('params', params)] if has_params else [])
        msg = enc(DictList(body))
        self.last = msg
        try:
            self.dev.t.write(msg)
        except OSError as e:
            self.died(f'write failed: {e}')
        return rid

    def recv(self, rid, timeout=TIMEOUT):
        """('result'|'error', value) for the reply to rid, or raise Dead."""
        end = time.monotonic() + timeout
        while True:
            try:
                msg = self.dev._read_message(max(0.1, end - time.monotonic()))
            except TimeoutError:
                if timeout != TIMEOUT:
                    return 'none', None
                self.findings.add('hang', f'no reply in {TIMEOUT} s', self.last)
                raise Dead('hang')
            except (ConnectionError, OSError) as e:
                self.died(str(e))
            if msg.get('id') != rid:
                continue
            if 'error' in msg:
                e = msg['error']
                self.count('err:%s' % (e.get('message') if isinstance(e, dict) else '?'))
                return 'error', msg['error']
            if 'result' in msg:
                return 'result', msg['result']
            self.findings.add('malformed-reply', repr(msg)[:200], self.last)
            return 'error', {}

    def died(self, why):
        self.findings.add('crash', f'device connection lost ({why})', self.last)
        raise Dead(why)

    def rpc(self, method, params, has_params=True):
        return self.recv(self.send(method, params, has_params))

    def deep(self):
        """Nested CBOR in one field.  The wire layer (upstream) silently drops messages nested deeper than about
        twenty levels, before any handler runs: that is not counted as a finding, but the device must still answer
        the next request, and anything it does answer must be right."""
        r = self.rng
        method = r.choice(['authority_get_pubkey', 'authority_get_watchonly', 'authority_get_everyday',
                           'authority_sign', 'authority_replace'])
        p = self.valid_params(method)
        v = r.choice([1, b'', 'a', {}])
        for _ in range(r.choice([5, 12, 17, 19, 25, 60, 200, 300])):
            v = r.choice([[v], {'v': v}])
        p[r.choice(list(p) or ['context'])] = v
        want = ok_request(method, p)
        kind, res = self.recv(self.send(method, p), 3)
        self.count(f'deep:{kind}')
        if kind == 'result' and want is False:
            self.findings.add('wrong-accept', f'{method} answered a nested value', self.last)
        self.resync()

    def resync(self):
        """Back to a device at rest: ask until it answers a plain request."""
        for _ in range(8):
            kind, v = self.rpc('get_version_info', None, False)
            if kind == 'result':
                return
        self.findings.add('stuck', 'device never left the exchange', self.last)
        raise Dead('stuck')

    def check_alive(self):
        self.resync()

    # -- single requests -----------------------------------------------------------------------------

    def valid_params(self, method):
        r = self.rng
        p = {}
        if r.random() < 0.4:
            p['wallet'] = r.choice([0, 1, 5, MAXI])
        if method in ('authority_get_everyday', 'authority_replace'):
            p['generation'] = r.choice([0, 1, 9, GENERATION_MAX])
        if method in ('authority_get_pubkey', 'authority_sign', 'authority_replace'):
            p['context'] = r.choice(['a', 'bank.example', 'x' * 64, 'ssh://me@host', 'agent:homelab/1'])
        if method == 'authority_sign':
            p['message'] = r.choice(['hi', 'pay 1 BTC to a', 'x' * 512, 'a b c ' * 20 + 'z', '~', 'The quick brown fox'])
        if method in ('authority_sign', 'authority_replace'):
            p['ae_host_commitment'] = ae_host_commit(r.randbytes(32))
            if r.random() < 0.2:
                p['old'] = []
        if method == 'authority_get_pubkey' and r.random() < 0.2:
            p['old'] = False
        return p

    def check_reference(self, method, p, result):
        w = p.get('wallet') or 0
        try:
            if method == 'authority_get_pubkey':
                ok = (result['pubkey'] == K.owner_pubkey(SEED, w, p['context'])
                      and result['hash_pubkey'] == K.owner_hash_key(SEED, w, p['context']).public)
            elif method == 'authority_get_watchonly':
                ok = (result['chain_code'], result['pubkey']) == tuple(K.watchonly_key(SEED, w))
            else:
                return
        except (KeyError, TypeError):
            ok = False
        if not ok:
            self.findings.add('wrong-result', f'{method} differs from the reference', self.last)

    def single(self, method):
        p = mutate(self.rng, self.valid_params(method))
        want = ok_request(method, p)
        kind, v = self.rpc(method, p)
        self.count(f'{method}:{kind}')
        if kind == 'result':
            if want is False:
                self.findings.add('wrong-accept', f'{method} answered a request that breaks the rules', self.last)
            elif want:
                self.check_reference(method, p, v)
        elif kind == 'error' and want and v.get('message') != 'Request cannot be displayed' and method in ('authority_get_pubkey', 'authority_get_watchonly',
                                                    'authority_get_everyday'):
            self.findings.add('wrong-refusal', f'{method} refused a valid request: {v}', self.last)
        if kind == 'error' and not isinstance(v, dict):
            self.findings.add('malformed-reply', repr(v)[:100], self.last)
        if kind == 'result' and method in ('authority_sign', 'authority_replace'):
            # the device is now waiting for authority_signature; the harness took the 'commit' reply only
            self.resync()
        return kind

    # -- the sign exchange ---------------------------------------------------------------------------

    def exchange(self):
        r = self.rng
        method = r.choice(['authority_sign', 'authority_replace'])
        base = self.valid_params(method)
        rho = r.randbytes(32)
        base['ae_host_commitment'] = ae_host_commit(rho)
        mutate_first = r.random() < 0.3
        p = mutate(r, base) if mutate_first else base
        want = ok_request(method, p)
        kind, rep = self.rpc(method, p)
        if kind == 'error':
            self.count('exchange:refused')
            if want and not mutate_first and rep.get('message') != 'Request cannot be displayed':
                self.findings.add('wrong-refusal', f'{method} refused a valid request: {rep}', self.last)
            self.resync()
            return
        if want is False:
            self.findings.add('wrong-accept', f'{method} answered a request that breaks the rules', self.last)
        if not (isinstance(rep, dict) and all(k in rep for k in ('signer_commitment', 'pubkey', 'id', 'hash_rdev'))):
            self.findings.add('malformed-reply', repr(rep)[:200], self.last)
            return self.resync()
        self.count('exchange:committed')
        commit = p.get('ae_host_commitment')
        ctx = p.get('context')
        w = p.get('wallet') or 0
        if is_int(w) and isinstance(ctx, str) and ok_context(ctx):
            if rep['pubkey'] != xonly_pubkey(K.owner_seckey(SEED, w, ctx)):
                self.findings.add('wrong-result', 'commitment reply under the wrong key', self.last)
        # step 2: the host's turn
        step = r.choice(['ok', 'ok', 'ok', 'badrho', 'flip', 'type', 'missing', 'extra', 'method', 'sign', 'repeat',
                         'wild', 'other', 'again'])
        ent = rho
        if step == 'ok':
            m2, q = 'authority_signature', {'ae_host_entropy': rho}
        elif step == 'badrho':
            ent = r.randbytes(32)
            m2, q = 'authority_signature', {'ae_host_entropy': ent}
        elif step == 'flip':
            ent = bytes([rho[0] ^ 1]) + rho[1:]
            m2, q = 'authority_signature', {'ae_host_entropy': ent}
        elif step == 'type':
            ent = wild(r)
            m2, q = 'authority_signature', {'ae_host_entropy': ent}
        elif step == 'missing':
            m2, q = 'authority_signature', {}
            if r.random() < 0.3:
                m2, q = 'authority_signature', None
        elif step == 'extra':
            m2, q = 'authority_signature', mutate(r, {'ae_host_entropy': rho, 'x': 1})
            ent = q.get('ae_host_entropy') if isinstance(q, dict) else None
        elif step == 'method':
            m2, q = r.choice(['authority_hash_signature', 'authority_holder', 'get_version_info', 'logout', 'cancel',
                              'authority_get_pubkey', 'authority_list_holders', '', 'x' * 300]), {'part': 0}
        elif step == 'sign':
            m2, q = 'authority_sign', self.valid_params('authority_sign')
        elif step == 'repeat':
            m2, q = method, p
        elif step == 'wild':
            m2, q = 'authority_signature', wild(r)
        elif step == 'again':
            m2, q = 'authority_signature', {'ae_host_entropy': rho}
        else:
            m2, q = 'authority_signature', mutate(r, {'ae_host_entropy': rho})
            ent = q.get('ae_host_entropy') if isinstance(q, dict) else None
        kind, sig = self.rpc(m2, q, q is not None)
        proper = m2 == 'authority_signature' and isinstance(q, dict) and ent == rho
        if kind == 'error':
            self.count('exchange:step2-error')
            if proper and step in ('ok', 'again'):
                self.findings.add('wrong-refusal', f'the right entropy was refused: {sig}', self.last)
            self.resync()
            return
        if m2 != 'authority_signature' or not isinstance(q, dict):
            # an answer to anything but authority_signature in this slot: the message must not have signed
            if m2 in ('authority_sign', 'authority_replace', 'authority_get_pubkey'):
                pass  # a result here can only be the answer to that fresh request; the oracle below catches signatures
            if isinstance(sig, dict) and 'signature' in sig:
                self.findings.add('wrong-accept', f'a signature in answer to {m2}', self.last)
            return self.resync()
        if not proper:
            self.findings.add('wrong-accept', f'a signature after entropy that does not match the commitment '
                              f'({step})', self.last)
            return self.resync()
        self.count('exchange:signed')
        rid = rep['id']
        if not (isinstance(sig, dict) and ae_host_verify(rid, rep['pubkey'], sig['signature'], rho,
                                                          rep['signer_commitment'])):
            self.findings.add('wrong-result', 'anti-exfil signature does not verify', self.last)
        # step 3: hash parts, with disorder
        hsig = {}
        order = list(range(sig.get('hash_signature_parts', HASH_PARTS)))
        ds = r.choice(['ok', 'ok', 'ok', 'skip', 'repeat', 'beyond', 'reverse', 'type', 'sign', 'extra', 'neg',
                       'other'])
        seq = order
        if ds == 'skip':
            seq = order[1:] or [1]
        elif ds == 'repeat':
            seq = [0, 0] + order[1:]
        elif ds == 'beyond':
            seq = order + [len(order), len(order) + 1, 2**32 - 1, 2**31]
        elif ds == 'reverse':
            seq = order[::-1]
        elif ds == 'neg':
            seq = [-1, 0]
        for i, part in enumerate(seq):
            m3, q3 = 'authority_hash_signature', {'part': part}
            if ds == 'type' and i == 1:
                q3 = {'part': wild(r)}
            elif ds == 'sign' and i == 1:
                m3, q3 = 'authority_sign', self.valid_params('authority_sign')
            elif ds == 'extra' and i == 1:
                q3 = mutate(r, {'part': part, 'x': 1})
            elif ds == 'other' and i == 1:
                m3, q3 = r.choice(['authority_signature', 'authority_holder', 'logout', 'get_version_info']), {}
            kind, chunk = self.rpc(m3, q3)
            if kind == 'error':
                self.count('exchange:part-error')
                if m3 == 'authority_hash_signature' and q3 == {'part': part} and part == i and ds in ('ok', 'repeat'):
                    if not (ds == 'repeat' and i == 1):
                        self.findings.add('wrong-refusal', f'part {part} refused: {chunk}', self.last)
                self.resync()
                return
            if m3 != 'authority_hash_signature' or q3 != {'part': part}:
                self.resync()
                return
            if part != i and ds not in ('ok',):
                self.findings.add('wrong-accept', f'hash part {part} given as number {i} of the exchange', self.last)
                self.resync()
                return
            if not isinstance(chunk, bytes):
                self.findings.add('malformed-reply', 'hash part is not bytes', self.last)
                return self.resync()
            hsig[part] = chunk
        if ds == 'ok' and len(hsig) == len(order):
            self.count('exchange:complete')
            full = b''.join(hsig[i] for i in order)
            self.record(commit, rid, rho, sig['signature'], full)
        else:
            self.resync()
        # after the last part the exchange is over; a stray part is an unknown method
        if ds == 'ok' and r.random() < 0.3:
            kind, _ = self.rpc(r.choice(['authority_hash_signature', 'authority_signature']),
                               {'part': 0, 'ae_host_entropy': rho})
            if kind == 'result':
                self.findings.add('wrong-accept', 'a message after the exchange ended got a result', self.last)
            self.resync()

    def record(self, commit, rid, rho, sig, hsig):
        """What one host commitment may lead to.  The device is stateless, so a host that reuses a commitment
        (and its entropy) with another message gets a second signature; that is sound only if the one-time
        values differ: the BIP340 nonce and the hash signature's randomizer, which fixes which one-time
        keys are used.  One hash under one commitment gives one signature, whatever entropy is offered."""
        if not isinstance(commit, bytes):
            return
        seen = self.sig_by_commit.setdefault(commit, {})
        if rid in seen:
            old = seen[rid]
            if old[0] != rho:
                self.findings.add('double-sign', 'one commitment and hash, two entropies accepted', self.last)
            elif old[1:] != (sig, hsig):
                self.findings.add('nondeterministic', 'same commitment, hash and entropy, different signatures',
                                  self.last)
            return
        for other, (_, osig, ohsig) in seen.items():
            self.count('replay:two-hashes-one-commitment')
            if osig[:32] == sig[:32] or ohsig[:16] == hsig[:16]:
                self.findings.add('nonce-reuse', 'two hashes under one commitment share a nonce or randomizer',
                                  self.last)
        seen[rid] = (rho, sig, hsig)

    def replay_commitment(self):
        """A host that reuses a commitment: with a different message, or with different entropy."""
        r = self.rng
        if not self.sig_by_commit:
            return
        commit = r.choice(list(self.sig_by_commit))
        rid, (rho, _, _) = next(iter(self.sig_by_commit[commit].items()))
        p = {'context': r.choice(['a', 'b.example']), 'message': r.choice(['one', 'two', 'three']),
             'ae_host_commitment': commit}
        kind, rep = self.rpc('authority_sign', p)
        if kind == 'error':
            return self.resync()
        entropy = rho if r.random() < 0.7 else r.randbytes(32)
        kind, sig = self.rpc('authority_signature', {'ae_host_entropy': entropy})
        if kind == 'result':
            if entropy != rho:
                self.findings.add('wrong-accept', 'signature for entropy that is not the committed one', self.last)
            else:
                ok = [self.rpc('authority_hash_signature', {'part': i}) for i in range(sig['hash_signature_parts'])]
                if all(k == 'result' for k, _ in ok):
                    self.record(commit, rep['id'], entropy, sig['signature'], b''.join(c for _, c in ok))
        self.resync()

    # -- holders -------------------------------------------------------------------------------------

    def holder_scenario(self):
        r = self.rng
        tmp = tempfile.TemporaryDirectory()
        try:
            holder = HolderFile(os.path.join(tmp.name, 'h', 'holder-secrets.json'))
            self.rpc('debug_clean_reset', None, False)
            self.resync()
            self.dev.debug_set_mnemonic(MNEMONIC)
            self.dev.auth_user(holder=holder)  # sets the PIN
            (hid,) = holder.ids()
            secret = holder.get(hid)
            self.dev.call('logout')
            self.count('holder:scenarios')
            for _ in range(r.randrange(3, 8)):
                self.holder_round(holder, hid, secret)
            # leave the device with the test seed loaded and no PIN
        finally:
            tmp.cleanup()
            try:
                self.rpc('debug_clean_reset', None, False)
                self.resync()
                self.dev.debug_set_mnemonic(MNEMONIC)
            except Dead:
                raise

    def attempts(self):
        self.resync()  # the device may still be waiting in the exchange: a stray request ends it
        v = self.dev.version_info()
        return v['JADE_STATE'], v.get('JADE_PIN_ATTEMPTS')

    def holder_round(self, holder, hid, secret):
        r = self.rng
        what = r.choice(['unlock', 'unlock', 'locked', 'list', 'remove', 'add'])
        if what == 'unlock':
            kind, v = self.rpc('auth_user', {'network': 'mainnet', 'epoch': 1700000000})
            if kind != 'result' or not (isinstance(v, dict) and 'holder_get' in v):
                self.findings.add('wrong-result', f'unlock did not ask for a holder: {kind} {v!r}'[:200], self.last)
                return self.resync()
            ans = {'id': hid, 'secret': secret} if r.random() < 0.15 else mutate(r, {'id': hid, 'secret': secret})
            # right id and secret, whatever else is in the map
            good = isinstance(ans, dict) and ans.get('id') == hid and ans.get('secret') == secret and all(
                type(ans.get(k)) is bytes for k in ('id', 'secret'))
            method = 'authority_holder' if r.random() < 0.85 else r.choice(
                ['authority_signature', 'authority_sign', 'authority_list_holders', 'get_version_info', 'logout', ''])
            has_params = r.random() >= 0.05
            if method != 'authority_holder' or not has_params:
                good = False
            kind, v = self.rpc(method, ans, has_params)
            state, att = self.attempts() if kind != 'dead' else (None, None)
            self.count(f'holder:unlock-{"good" if good else "bad"}-{kind}')
            if good and r.random() < 2:
                if kind != 'result' or state != 'READY':
                    self.findings.add('wrong-refusal', f'right holder answer refused: {v}', self.last)
            elif not good and (state == 'READY' or kind == 'result' and v is True):
                self.findings.add('wrong-accept', 'unlocked with a wrong holder answer', self.last)
            if not good and att is not None and att != 3:
                self.findings.add('attempt-burned', f'a refused holder answer left {att} attempts', self.last)
            if state == 'READY':
                self.dev.call('logout')
            else:
                self.resync()
                st, _ = self.attempts()
                if st == 'READY':
                    self.dev.call('logout')
        elif what == 'locked':  # holder methods on a locked device must refuse
            m = r.choice(['authority_add_holder', 'authority_list_holders', 'authority_remove_holder', 'authority_holder'])
            kind, v = self.rpc(m, mutate(r, {'id': hid, 'secret': secret, 'stored': True}))
            if kind == 'result':
                self.findings.add('wrong-accept', f'{m} answered on a locked device', self.last)
            self.resync()
        else:
            self.dev.auth_user(holder=holder)
            if what == 'list':
                m, p = 'authority_list_holders', r.choice([None, {}, wild(r), {'x': wild(r)}])
                kind, v = self.rpc(m, p, p is not None)
                if kind != 'result' or v.get('ids') != [hid]:
                    self.findings.add('wrong-result', f'list_holders: {kind} {v!r}'[:200], self.last)
            elif what == 'remove':
                p = mutate(r, {'id': r.choice([hid, r.randbytes(16), b'\0' * 16])})
                kind, v = self.rpc('authority_remove_holder', p)
                if kind == 'result':  # the only holder, or one that does not exist: never removable
                    self.findings.add('wrong-accept', 'remove_holder succeeded on the last/unknown holder', self.last)
            else:
                self.holder_add(holder, hid)
            self.resync()
            if self.attempts()[0] == 'READY':
                kind, v = self.rpc('authority_list_holders', None, False)
                if kind != 'result' or hid not in v['ids']:
                    self.findings.add('wrong-result', 'the first holder vanished', self.last)
                self.dev.call('logout')

    def holder_add(self, holder, hid):
        """authority_add_holder with a spoiled confirmation."""
        r = self.rng
        kind, v = self.rpc('authority_add_holder', None, r.random() < 0.8)
        if kind != 'result' or not (isinstance(v, dict) and 'holder_store' in v):
            return
        nid, nsecret = v['holder_store']['id'], v['holder_store']['secret']
        ans = mutate(r, {'id': nid, 'stored': True})
        good = isinstance(ans, dict) and type(ans.get('id')) is bytes and ans.get('id') == nid \
            and ans.get('stored') is True
        m = r.choice(['authority_holder'] * 5 + ['authority_sign', 'cancel', 'authority_signature'])
        if m == 'cancel':  # the device answers a cancel in this exchange with nothing
            self.send(m, ans)
        else:
            self.rpc(m, ans)
        self.resync()
        kind, ids = self.rpc('authority_list_holders', None, False)
        if kind == 'result' and nid in ids['ids'] and not good:
            self.findings.add('wrong-accept', 'a holder was recorded without a proper stored confirmation', self.last)
        if kind == 'result' and len(ids['ids']) > 1:
            self.rpc('authority_remove_holder', {'id': nid})  # tidy up if it did get in (and was approved)
            self.resync()

    # -- loop ----------------------------------------------------------------------------------------

    def iteration(self):
        r = self.rng.random()
        if r < 0.40:
            self.single(self.rng.choice(['authority_get_pubkey', 'authority_get_watchonly', 'authority_get_everyday']))
        elif r < 0.50:
            self.single(self.rng.choice(['authority_sign', 'authority_replace']))
        elif r < 0.60:
            self.deep()
        elif r < 0.93:
            self.exchange()
        elif r < 0.98:
            self.replay_commitment()
        else:
            self.holder_scenario()
        self.count('iterations')

    def run(self, seconds):
        self.dev.debug_set_mnemonic(MNEMONIC)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                self.iteration()
            except Dead:
                try:
                    self.connect()
                    self.dev.debug_set_mnemonic(MNEMONIC)
                except (Dead, Exception):
                    break
        try:
            self.resync()
        except Exception:
            pass
        return self.stats, self.findings


def run(seconds, seed, spec=None):
    spec = spec or os.environ.get('DEVICE', 'tcp:127.0.0.1:30133')
    return Fuzzer(spec, seed).run(seconds)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--seconds', type=float, default=60)
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--device', help='tcp:host:port (default $DEVICE)')
    a = ap.parse_args()
    t = time.time()
    stats, f = run(a.seconds, a.seed, a.device)
    print(f'seed {a.seed}, {time.time() - t:.0f} s, {len(f.items)} findings')
    for k in sorted(stats):
        print(f'  {k}: {stats[k]}')
    return 1 if f.items else 0


if __name__ == '__main__':
    sys.exit(main())
