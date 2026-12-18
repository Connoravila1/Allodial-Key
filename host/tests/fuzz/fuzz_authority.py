"""Fuzz harness for the recognizer, the protocol builders, both hash-signature
verifiers and the message checks.  Deterministic per seed.

  python3 tests/fuzz/fuzz_authority.py --seconds 60 --seed 1 [--target recognizer|protocol|hashsig|message|all]

Run from the host directory.  Findings are printed one per line and make the
exit status 1.  The hashsig target also drives the C verifier through
build/hashsig_cli when it has been built (tests/c/build.sh).
"""

import argparse
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import time

HOST = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
if HOST not in sys.path:
    sys.path.insert(0, HOST)

from authority import hashsig as hs                       # noqa: E402
from authority import keys as K                           # noqa: E402
from authority import message as M                        # noqa: E402
from authority import protocol as P                       # noqa: E402
from authority.holder import SoftwareHolder               # noqa: E402
from authority.recognizer import Recognizer, BODY_FIELDS  # noqa: E402
from authority.secp import schnorr_sign, xonly_pubkey     # noqa: E402

CLI = os.path.join(HOST, 'build', 'hashsig_cli')
CTX = 'fuzz.example'
HEX = '0123456789abcdef'
PRINTABLE = ''.join(chr(c) for c in range(0x21, 0x7F))


class Deadline:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def over(self):
        return time.monotonic() >= self.end


class Findings:
    def __init__(self):
        self.items = []

    def add(self, target, what, **detail):
        self.items.append({'target': target, 'what': what, **detail})

    def __bool__(self):
        return bool(self.items)


class Seeded:
    """os.urandom from the run's generator, so signatures and challenges repeat per seed."""

    def __init__(self, rng):
        self.rng, self.real = rng, os.urandom

    def __enter__(self):
        os.urandom = lambda n: self.rng.randbytes(n)

    def __exit__(self, *a):
        os.urandom = self.real


def junk(rng, depth=0):
    """A value of any JSON-ish (and some non-JSON) type."""
    k = rng.randrange(16 if depth < 2 else 11)
    if k == 0:
        return None
    if k == 1:
        return rng.choice([True, False])
    if k == 2:
        return rng.choice([0, 1, -1, 2**31, 2**31 - 1, 2**32, 2**63 - 1, 2**63, 2**64, -2**63, 10**30, rng.randrange(1000)])
    if k == 3:
        return rng.choice([0.0, 1.0, -0.0, 1.5, float('nan'), float('inf'), 1e30])
    if k == 4:
        return ''
    if k == 5:
        return ''.join(rng.choice(HEX) for _ in range(rng.choice([8, 16, 32, 64, 128, 31, 33, 65])))
    if k == 6:
        return ''.join(chr(rng.randrange(0x110000 if rng.random() < .2 else 128)) for _ in range(rng.randrange(40))
                       ).replace('\ud800', '?')
    if k == 7:
        return rng.randbytes(rng.choice([0, 1, 16, 32, 64]))
    if k == 8:
        return rng.choice(['none', ' ', 'a b', 'a\n', '\x00', '\u00e9', '\uff21', 'x' * 257, 'x' * 256, '0x' + '0' * 62])
    if k == 9:
        return 'A' * 64
    if k == 10:
        return bytearray(rng.randbytes(32))
    if k in (11, 12):
        return [junk(rng, depth + 1) for _ in range(rng.randrange(3))]
    return {str(junk(rng, 9)): junk(rng, depth + 1) for _ in range(rng.randrange(3))}


# =============================================================================
# 1. recognizer
# =============================================================================

def flip_hex(rng, s):
    i = rng.randrange(len(s))
    return s[:i] + rng.choice([c for c in HEX if c != s[i]]) + s[i + 1:]


def mutate_hex(rng, s, pool):
    ops = ['flip', 'flip', 'flip', 'upper', 'drop_last', 'drop_first', 'append', 'zeros', 'rand', 'xs', 'empty',
           'space', 'prefix', 'nul', 'swap', 'splice', 'splice', 'junk', 'none', 'int', 'list', 'dict', 'bool',
           'nl', 'double', 'half']
    op = rng.choice(ops)
    if op == 'flip':
        return flip_hex(rng, s)
    if op == 'upper':
        return s.upper() if s.upper() != s else flip_hex(rng, s)
    if op == 'drop_last':
        return s[:-1]
    if op == 'drop_first':
        return s[1:]
    if op == 'append':
        return s + rng.choice(HEX) + rng.choice(HEX)
    if op == 'zeros':
        return '0' * len(s)
    if op == 'rand':
        return ''.join(rng.choice(HEX) for _ in s)
    if op == 'xs':
        return 'x' * len(s)
    if op == 'empty':
        return ''
    if op == 'space':
        return s + ' '
    if op == 'prefix':
        return '0x' + s[2:]
    if op == 'nul':
        return s[:-1] + '\x00'
    if op == 'nl':
        return s + '\n'
    if op == 'double':
        return s + s
    if op == 'half':
        return s[:len(s) // 2]
    if op == 'swap':
        i, j = rng.randrange(len(s)), rng.randrange(len(s))
        l = list(s)
        l[i], l[j] = l[j], l[i]
        return ''.join(l)
    if op == 'splice':
        same = [v for v in pool if isinstance(v, str) and len(v) == len(s)]
        return rng.choice(same) if same else flip_hex(rng, s)
    if op == 'none':
        return None
    if op == 'int':
        return int(s[:8], 16) if s[:8] else 0
    if op == 'list':
        return [s]
    if op == 'dict':
        return {'x': s}
    if op == 'bool':
        return True
    return junk(rng)


def mutate_int(rng, n):
    cands = [n + 1, n - 1, 0, -1, 1, 2**31, 2**31 - 1, 2**32, 2**63 - 1, 2**63, 2**64, n + 2**32, n + 2**64, n * 2,
             float(n), str(n), ' %d' % n, '+%d' % n, '0%d' % n, True, False, None, [n], {'v': n}, float('nan'),
             n + 0.5, '%d.0' % n, hex(n), b'%d' % n, 100001, 100000, 2**31 + n]
    return rng.choice(cands)


def mutate_address(rng, a):
    ops = [a + rng.choice(PRINTABLE), a[:-1] or 'x', a.upper() if a.upper() != a else a + 'x', a + ' ', ' ' + a,
           a + '\n', a + '\x00', a + '\u00e9', a.replace('a', '\u0430') if 'a' in a else a + '\u0430',
           'none' if a != 'none' else 'nome', '', a + 'x' * 256, a + ' sequence 1', a[:len(a) // 2],
           a + '\uff0e', a + '\u200b', a.encode(), [a], a[::-1] if a[::-1] != a else a + '~']
    if a:
        i = rng.randrange(len(a))
        ops.append(a[:i] + rng.choice([c for c in PRINTABLE if c != a[i]]) + a[i + 1:])
    return rng.choice(ops)


def mutate_entries(rng, entries, pool):
    """A list of dicts (the key pairs of a sign-up, the signatures of an owner action) with one change: a field
    mutated, dropped or junk, an entry dropped, repeated, emptied or given a field of another entry."""
    m = copy.deepcopy(entries)
    op = rng.randrange(6)
    i = rng.randrange(len(m))
    if op == 0 and len(m) > 1:
        del m[i]
    elif op == 1:
        m.append(copy.deepcopy(m[i]))
    elif op == 2:
        m[i] = {}               # (a reordered list means the same, so it is not a mutation)
    elif op == 3 and len(m) > 1:
        j = rng.randrange(len(m))
        f = rng.choice(list(m[i]))
        m[i][f] = copy.deepcopy(m[j].get(f))
    else:
        f = rng.choice(list(m[i]))
        v = m[i][f]
        r = rng.random()
        if r < .15:
            m[i].pop(f)
        elif r < .3:
            m[i][f] = junk(rng)
        elif isinstance(v, int) and not isinstance(v, bool):
            m[i][f] = mutate_int(rng, v)
        elif isinstance(v, str):
            m[i][f] = mutate_hex(rng, v, [])
        else:
            m[i][f] = junk(rng)
    return m


def mutants(rng, name, body, pool, n):
    """n structure-aware mutations of a valid body; each differs from it."""
    orig = json.dumps(body, sort_keys=True)
    out = []
    keys = list(body)
    for _ in range(n * 3):
        if len(out) >= n:
            break
        m = copy.deepcopy(body)
        for _ in range(1 if rng.random() < .8 else 2):
            k = rng.choice(keys)
            v = body[k]
            r = rng.random()
            if r < .08:
                m.pop(k, None)
            elif r < .12:
                m[k] = junk(rng)
            elif r < .22:
                other = rng.choice(keys)
                m[k] = body[other]
            elif k == 'address':
                m[k] = mutate_address(rng, v)
            elif isinstance(v, list) and v and all(isinstance(e, dict) for e in v) and rng.random() < .8:
                m[k] = mutate_entries(rng, v, pool)
            elif isinstance(v, bool) or not isinstance(v, (int, str)):
                m[k] = junk(rng)
            elif isinstance(v, int):
                m[k] = mutate_int(rng, v)
            else:
                m[k] = mutate_hex(rng, v, pool.get(k, []))
        try:
            if json.dumps(m, sort_keys=True) == orig:
                continue
        except (TypeError, ValueError):
            pass
        out.append(m)
    return out


class RecScenario:
    def __init__(self, rng, fnd, deadline, tmp, per_body):
        self.rng, self.fnd, self.deadline, self.per_body = rng, fnd, deadline, per_body
        self.path = os.path.join(tmp, 'store.json')
        if os.path.exists(self.path):
            os.remove(self.path)
        self.clock = [1000.0]
        self.rec = Recognizer(CTX, store_path=self.path, now=lambda: self.clock[0])
        self.pool = {}
        self.n_mut = self.n_accepted_valid = 0

    def snap(self):
        return copy.deepcopy(self.rec.accounts), dict(self.rec.challenges), self.file()

    def file(self):
        return open(self.path, 'rb').read() if os.path.exists(self.path) else None

    def restore(self, s):
        self.rec.accounts, self.rec.challenges = copy.deepcopy(s[0]), dict(s[1])

    def reload_equal(self, what):
        r2 = Recognizer(CTX, store_path=self.path)
        if r2.accounts != self.rec.accounts and not (not os.path.exists(self.path) and not self.rec.accounts):
            self.fnd.add('recognizer', 'store reload differs from memory', after=what)

    def attempt(self, name, body, label, expect_refuse=True):
        s = self.snap()
        try:
            res = self.rec.handle(name, body)
        except BaseException as e:      # noqa: BLE001  the recognizer must never raise
            self.fnd.add('recognizer', 'raised', request=name, error=repr(e), body=shorten(body), label=label)
            self.restore(s)
            return None
        self.n_mut += 1
        if not isinstance(res, dict) or 'ok' not in res:
            self.fnd.add('recognizer', 'bad reply shape', request=name, reply=repr(res)[:100])
        elif res['ok'] and expect_refuse:
            self.fnd.add('recognizer', 'ACCEPTED MUTATION', request=name, body=shorten(body), label=label)
        elif not res['ok']:
            if (self.rec.accounts != s[0]) or self.file() != s[2]:
                self.fnd.add('recognizer', 'refusal changed the store', request=name, body=shorten(body))
        self.restore(s)
        return res

    def fuzz_body(self, name, body):
        """All mutants of one valid body, to its own request and (a few) to the others."""
        for m in mutants(self.rng, name, body, self.pool, self.per_body):
            if self.deadline.over():
                return
            self.attempt(name, m, 'mutant')
        for other in self.rng.sample(list(BODY_FIELDS), 2):
            if other != name:
                self.attempt(other, body, 'wrong request name')
        for k, v in body.items():
            self.pool.setdefault(k, []).append(v)

    def commit(self, name, body):
        res = self.rec.handle(name, body)
        if not res.get('ok'):
            self.fnd.add('recognizer', 'valid request refused', request=name, reply=res, body=shorten(body))
            return False
        self.n_accepted_valid += 1
        if name != 'signin':
            self.reload_equal(name)
        # replay of the very same body must now be refused
        if name in ('signup', 'signin', 'contact', 'chain', 'replace', 'swap'):
            self.attempt(name, body, 'replay', expect_refuse=True)
        return True

    def run(self, holder):
        rec, rng = self.rec, self.rng
        exp = CTX
        info = rec.info()
        su = holder.signup(info, exp)
        self.fuzz_body('signup', su)
        if not self.commit('signup', su):
            return
        # the same sign-up with a fresh challenge must report an existing account
        info = rec.info()
        self.fuzz_body('signin', holder.signin(info, exp))
        if not self.commit('signin', holder.signin(info, exp)):
            return
        for seq in sorted(rng.sample(range(1, 50), 2)):
            body = holder.set_contact(rec.info(), exp, rng.choice(['a@b.example', 'none', 'x', '~!#$%^&*()', 'q' * 256,
                                                                     '\\"\'<>{}%']), seq)
            self.fuzz_body('contact', body)
            self.commit('contact', body)
        length = rng.choice([1, 2, 5, 40])
        body = holder.register_chain(rec.info(), exp, rng.randrange(1, 9), length)
        self.fuzz_body('chain', body)
        if not self.commit('chain', body):
            return
        for _ in range(min(length, 3)):
            body = holder.signin_chain(rec.info(), exp)
            self.fuzz_body('signin-chain', body)
            self.commit('signin-chain', body)
            self.attempt('signin-chain', body, 'replay')
        # clock: a challenge older than the ttl must be refused
        info = rec.info()
        body = holder.signin(info, exp)
        self.clock[0] += P.CHALLENGE_TTL + 1
        self.attempt('signin', body, 'expired challenge')
        body = holder.replace(rec.info(), exp, holder.generation + rng.choice([1, 2, P.REPLACE_STEP]))
        self.fuzz_body('replace', body)
        self.commit('replace', body)
        self.attempt('signin-chain', {'account': body['account'], 'value': '00' * 32}, 'chain after replace')
        if holder.slot_count == 3:
            # a seed is replaced: the other two slots swap it in, once; then the new pair signs, the old does not
            holder.set_seed(rng.randrange(1, 4), rng.randbytes(64))
            slot = rng.choice([s for s in (1, 2, 3) if holder.known[exp]['keys'][s - 1] != dict(
                zip(('curve', 'hash'), (k.hex() for k in holder._slot_keys(exp, s))))] or [1])
            body = holder.swap(rec.info(), exp, slot, rng.choice([1, 2, 1024]))
            self.fuzz_body('swap', body)
            if self.commit('swap', body):
                holder.swap_applied(exp, body)
                self.fuzz_body('contact', holder.set_contact(rec.info(), exp, 'z@example.org', 99))
        self.reload_equal('end')


def shorten(x):
    s = json.dumps(x, default=repr)
    return s if len(s) < 1500 else s[:1500] + '...'


def random_json_body(rng):
    name = rng.choice(list(BODY_FIELDS) + ['', 'info', 'SIGNUP', 'signup ', 'signin-chain\n', 12, None, ('signup',)])
    if rng.random() < .5:
        return name, junk(rng)
    fields = BODY_FIELDS.get(name, ('account',)) if isinstance(name, str) else ('account',)
    return name, {f: junk(rng) for f in fields if rng.random() < .9}


def target_recognizer(rng, seconds, fnd):
    d = Deadline(seconds)
    stats = {'iterations': 0, 'attempts': 0, 'valid_accepted': 0}
    seeds = [rng.randbytes(64) for _ in range(3)]
    with tempfile.TemporaryDirectory() as tmp, Seeded(rng):
        holders = [SoftwareHolder(s) for s in seeds] + [SoftwareHolder(seeds)]
        while not d.over():
            sc = RecScenario(rng, fnd, d, tmp, per_body=rng.choice([30, 60, 120]))
            h = rng.choice(holders)
            h = SoftwareHolder(h.seeds) if rng.random() < .5 else h     # fresh chain/generation state sometimes
            h.generation = 0
            h.kept.clear()      # a new scenario is a new recognizer: no kept branches of an earlier one's generations
            try:
                sc.run(h)
            except Exception as e:      # noqa: BLE001
                fnd.add('recognizer', 'scenario failed', error=repr(e), seed=getattr(fnd, 'seed', None), iteration=stats['iterations'])
            # random JSON against a populated recognizer
            for _ in range(200):
                name, body = random_json_body(rng)
                sc.attempt(name, body, 'random json')
            stats['iterations'] += 1
            stats['attempts'] += sc.n_mut
            stats['valid_accepted'] += sc.n_accepted_valid
    return stats


# =============================================================================
# 2. protocol
# =============================================================================

def parse_statement(s):
    """Independent parser: statement text -> field tuple, or None."""
    t = s.split(' ')
    try:
        if t[:3] == ['sign', 'up', 'keys'] and t[4] == 'everyday' and t[6] == 'generation' and t[8] == 'challenge' \
                and len(t) == 10:
            return ('signup', t[3], t[5], int(t[7]), t[9])
        if t[0] == 'swap' and len(t) == 9 and t[1] == 'slot' and t[3] == 'curve' and t[5] == 'hash' \
                and t[7] == 'sequence':
            return ('swap', int(t[2]), t[4], t[6], int(t[8]))
        if t[:3] == ['sign', 'in', 'challenge'] and len(t) == 4:
            return ('signin', t[3])
        if t[0] == 'contact' and len(t) == 4 and t[2] == 'sequence':
            return ('contact', t[1], int(t[3]))
        if t[0] == 'chain' and len(t) == 9 and t[1] == 'generation' and t[3] == 'series' and t[5] == 'anchor' \
                and t[7] == 'length':
            return ('chain', int(t[2]), int(t[4]), t[6], int(t[8]))
    except (IndexError, ValueError):
        pass
    return None


def rand_addr(rng):
    n = rng.choice([1, 1, 2, 3, 10, 64, 255, 256])
    mode = rng.randrange(4)
    if mode == 0:
        return ''.join(rng.choice(PRINTABLE) for _ in range(n))
    if mode == 1:
        return ''.join(rng.choice('a1_-.@') for _ in range(n))
    if mode == 2:
        return rng.choice(['none', 'sequence', 'generation', 'chain', 'contact', 'sign', 'challenge', '0', '00', '-1'])
    return ''.join(rng.choice('sequence0123 ').strip() or 's' for _ in range(n))[:256] or 's'


def rand_int(rng, hi):
    return rng.choice([0, 1, 2, 9, 10, 99, 100, hi, hi - 1, rng.randrange(hi + 1), rng.randrange(1000)])


def target_protocol(rng, seconds, fnd):
    d = Deadline(seconds)
    seen = {}
    n = parse_n = junk_n = 0
    imax = K.INDEX_MAX
    while not d.over():
        # -- valid tuples: parse back and injectivity
        for _ in range(200):
            kind = rng.choice(['signup', 'signin', 'contact', 'chain', 'swap'])
            b32 = lambda: rng.choice([bytes(32), b'\xff' * 32, rng.randbytes(32)])      # noqa: E731
            if kind == 'signup':
                a, hk, g, c = b32(), b32(), rand_int(rng, P.SIGNUP_GENERATION_MAX), rng.randbytes(16)
                tup, text = ('signup', a.hex(), hk.hex(), g, c.hex()), P.signup_statement(a, hk, g, c)
            elif kind == 'swap':
                sl, cv, hk, sq = rng.choice([1, 2, 3]), b32(), b32(), rand_int(rng, 2**63 - 1)
                tup, text = ('swap', sl, cv.hex(), hk.hex(), sq), P.swap_statement(sl, cv, hk, sq)
            elif kind == 'signin':
                c = rng.randbytes(16)
                tup, text = ('signin', c.hex()), P.signin_statement(c)
            elif kind == 'contact':
                a, s = rand_addr(rng), rand_int(rng, 2**63 - 1)
                tup, text = ('contact', a, s), P.contact_statement(a, s)
            else:
                g, s, an, ln = rand_int(rng, imax), rand_int(rng, 2**63 - 1), b32(), max(1, rand_int(rng, P.CHAIN_LENGTH_MAX))
                tup, text = ('chain', g, s, an.hex(), ln), P.chain_statement(g, s, an, ln)
            n += 1
            if parse_statement(text) != tup:
                fnd.add('protocol', 'statement does not parse back', tuple=tup, text=text)
            old = seen.setdefault(text, tup)
            if old != tup:
                fnd.add('protocol', 'two tuples, one statement', a=old, b=tup, text=text)
            if not M.message_valid(text):
                fnd.add('protocol', 'statement not a valid message', text=text)
        # -- junk arguments: only ProtocolError allowed
        for _ in range(400):
            fn, args = rng.choice([
                (P.hex_field, lambda: (junk(rng), rng.choice([0, 1, 16, 32, 64]), 'x')),
                (P.int_field, lambda: (junk(rng), rng.choice([0, 1, -5]), rng.choice([1, 2**31, 2**63]), 'x')),
                (P.address_valid, lambda: (junk(rng),)),
                (P.signup_statement, lambda: (junk(rng), junk(rng), junk(rng), junk(rng))),
                (P.signin_statement, lambda: (junk(rng),)),
                (P.contact_statement, lambda: (junk(rng), junk(rng))),
                (P.chain_statement, lambda: (junk(rng), junk(rng), junk(rng), junk(rng))),
                (P.swap_statement, lambda: (junk(rng), junk(rng), junk(rng), junk(rng))),
                (P.swap_statement, lambda: (rng.choice([0, 1, 3, 4, -1]), rng.randbytes(rng.choice([31, 32, 33])), rng.randbytes(32),
                                            rand_int(rng, 2**64))),
                (P.contact_statement, lambda: (rand_addr(rng) + rng.choice(['', ' ', '\n', '\u00e9']), rand_int(rng, 2**64))),
                (P.chain_statement, lambda: (rand_int(rng, 2**32), rand_int(rng, 2**64), rng.randbytes(32), rand_int(rng, 2**20))),
                (P.signup_statement, lambda: (rng.randbytes(rng.choice([31, 32, 33])), rng.randbytes(32), rand_int(rng, 2**32), rng.randbytes(rng.choice([15, 16, 17])))),
                (P.chain_seed, lambda: (junk(rng), junk(rng))),
                (P.chain_step, lambda: (junk(rng), junk(rng))),
                (P.chain_accepts, lambda: (junk(rng), junk(rng), junk(rng))),
                (P.chain_anchor, lambda: (junk(rng), rng.choice([-1, 0, 1, 3, 2**40, None, 'x', 100001]))),
                (P.chain_value, lambda: (rng.randbytes(32), rng.choice([-1, 0, 1, 3, None, 'x', 1.5, True]))),
            ])
            a = args()
            junk_n += 1
            try:
                res = fn(*a)
            except P.ProtocolError:
                continue
            except BaseException as e:      # noqa: BLE001
                fnd.add('protocol', 'non-ProtocolError', fn=fn.__name__, args=repr(a)[:200], error=repr(e)[:120])
                continue
            if fn is P.hex_field and isinstance(res, bytes) and res.hex() != a[0]:
                fnd.add('protocol', 'hex_field accepted a non-canonical form', args=repr(a)[:100])
            if fn is P.address_valid and res and not parse_ok_address(a[0]):
                fnd.add('protocol', 'address accepted but not one word', args=repr(a[0])[:100])
            if fn is P.int_field and not (isinstance(res, int) and not isinstance(res, bool)):
                fnd.add('protocol', 'int_field returned a non-int', args=repr(a)[:100])
    return {'valid_statements': n, 'unique': len(seen), 'junk_calls': junk_n}


def parse_ok_address(a):
    return isinstance(a, str) and a == a.strip() and ' ' not in a and a.isascii() and a.isprintable() and a


# =============================================================================
# 3. hashsig, Python and C
# =============================================================================

class CVerifier:
    def __init__(self):
        self.p = subprocess.Popen([CLI], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def verify(self, pk, msg, sig):
        h = lambda b: b.hex() or '-'      # noqa: E731
        self.p.stdin.write(f'verify {h(pk)} {h(msg)} {h(sig)}\n')
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if line == '':
            raise RuntimeError('hashsig_cli died (rc %s) on pk=%s msg=%s siglen=%d' % (self.p.poll(), pk.hex(), msg.hex(), len(sig)))
        return line.strip() == '1'

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def hs_mutations(rng, pk, msg, sig):
    """(pk, msg, sig, label) all different from the valid triple (all must be rejected)."""
    sig_ba = bytearray(sig)
    kind = rng.randrange(14)
    if kind <= 3:
        pos = rng.choice([rng.randrange(len(sig)), rng.randrange(16), len(sig) - 1 - rng.randrange(16),
                          16 + 112 * rng.randrange(36) + rng.choice([0, 15, 16, 111]), rng.randrange(len(sig))])
        sig_ba[pos] ^= 1 << rng.randrange(8)
        return pk, msg, bytes(sig_ba), f'sigbit@{pos}'
    if kind == 4:
        pos = rng.randrange(len(sig))
        sig_ba[pos] = (sig_ba[pos] + rng.randrange(1, 256)) % 256
        return pk, msg, bytes(sig_ba), f'sigbyte@{pos}'
    if kind == 5:
        i, j = rng.sample(range(len(sig) // 16), 2)
        if sig[16 * i:16 * i + 16] == sig[16 * j:16 * j + 16]:
            return pk, msg, bytes(len(sig)), 'zero-sig'
        sig_ba[16 * i:16 * i + 16], sig_ba[16 * j:16 * j + 16] = sig[16 * j:16 * j + 16], sig[16 * i:16 * i + 16]
        return pk, msg, bytes(sig_ba), f'swap-blocks {i},{j}'
    if kind == 6:
        return pk, msg, rng.choice([sig[:-1], sig + b'\0', sig[:16], b'', sig[:len(sig) // 2], sig + sig[:16], sig[1:], b'\0' + sig,
                                    rng.randbytes(rng.choice([1, 31, 9535, 9537, 9600]))]), 'length'
    if kind == 7:
        m = bytearray(msg or b'\0')
        if msg and rng.random() < .7:
            m[rng.randrange(len(m))] ^= 1 << rng.randrange(8)
        else:
            m = bytearray(msg + bytes([rng.randrange(256)]))
        return pk, bytes(m), sig, 'msg'
    if kind == 8:
        return pk, rng.choice([msg[:-1] if msg else b'\0', b'\0' + msg, msg + b'\0']), sig, 'msg-len'
    if kind in (9, 10):
        p = bytearray(pk)
        pos = rng.randrange(len(p))
        p[pos] ^= 1 << rng.randrange(8)
        return bytes(p), msg, sig, f'pkbit@{pos}'
    if kind == 11:
        return pk[16:] + pk[:16], msg, sig, 'pk-halves-swapped'
    if kind == 12:
        return rng.randbytes(32), msg, sig, 'random-pk'
    return pk, msg, rng.randbytes(len(sig)), 'random-sig'


def target_hashsig(rng, seconds, fnd):
    d = Deadline(seconds)
    c = CVerifier() if os.path.exists(CLI) else None
    stats = {'checks': 0, 'c': c is not None, 'valid_checked': 0}
    keys = [hs.Key(rng.randbytes(32)) for _ in range(3)]
    try:
        while not d.over():
            k = rng.choice(keys)
            msg = rng.choice([b'', rng.randbytes(rng.choice([1, 16, 32, 100, 1000])), b'\0' * 32])
            sig = hs.sign(k, msg, rng.randbytes(16))
            tests = [(k.public, msg, sig, 'valid')]
            tests += [hs_mutations(rng, k.public, msg, sig) for _ in range(150)]
            other = rng.choice([x for x in keys if x is not k])
            tests.append((other.public, msg, sig, 'other-key'))
            tests.append((k.public, msg, hs.sign(k, msg + b'x', rng.randbytes(16)), 'sig-of-other-msg'))
            for pk, m, s, label in tests:
                if d.over() and label != 'valid':
                    break
                py = hs.verify(pk, m, s)
                stats['checks'] += 1
                cv = None
                if c is not None and len(s) <= 10000 and len(pk) == 32 and len(m) <= 3000:
                    cv = c.verify(pk, m, s)
                if label == 'valid':
                    stats['valid_checked'] += 1
                    if not py or cv is False:
                        fnd.add('hashsig', 'valid signature rejected', py=py, c=cv)
                elif py:
                    fnd.add('hashsig', 'PYTHON ACCEPTED MUTATION', label=label, pk=pk.hex(), msg=m.hex(), sig=s.hex()[:80])
                elif cv:
                    fnd.add('hashsig', 'C ACCEPTED MUTATION', label=label, pk=pk.hex(), msg=m.hex())
                if cv is not None and cv != py:
                    fnd.add('hashsig', 'Python and C disagree', label=label, py=py, c=cv, pk=pk.hex(), msg=m.hex())
            # purely random inputs
            for _ in range(5):
                pk, m, s = rng.randbytes(32), rng.randbytes(rng.randrange(64)), rng.randbytes(rng.choice([hs.SIG_LEN, hs.SIG_LEN, 100]))
                py = hs.verify(pk, m, s)
                cv = c.verify(pk, m, s) if c else None
                stats['checks'] += 1
                if py or cv:
                    fnd.add('hashsig', 'random input accepted', py=py, c=cv)
    finally:
        if c:
            c.close()
    return stats


def hashsig_exhaustive_bits(rng, seconds, fnd):
    """Flip every bit of one signature (random order, until the clock runs out) in both verifiers."""
    d = Deadline(seconds)
    c = CVerifier() if os.path.exists(CLI) else None
    k = hs.Key(rng.randbytes(32))
    msg = rng.randbytes(32)
    sig = hs.sign(k, msg, rng.randbytes(16))
    bits = list(range(len(sig) * 8))
    rng.shuffle(bits)
    n = 0
    for b in bits:
        if d.over():
            break
        s = bytearray(sig)
        s[b // 8] ^= 1 << (b % 8)
        py = hs.verify(k.public, msg, bytes(s))
        cv = c.verify(k.public, msg, bytes(s)) if c else None
        n += 1
        if py or cv:
            fnd.add('hashsig', 'bit flip accepted', bit=b, py=py, c=cv)
    if c:
        c.close()
    return {'bits_flipped': n, 'of': len(bits)}


# =============================================================================
# 4. message
# =============================================================================

CTX_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789._:/@-'


def rand_ctx(rng):
    return ''.join(rng.choice(CTX_CHARS) for _ in range(rng.choice([1, 2, 5, 20, 63, 64])))


def rand_msg(rng):
    words = [''.join(rng.choice(PRINTABLE) for _ in range(rng.randrange(1, 12))) for _ in range(rng.randrange(1, 8))]
    return ' '.join(words)[:512].strip()


def mut_bytes(rng, b, n=None):
    b = bytearray(b)
    i = rng.randrange(len(b))
    b[i] ^= 1 << rng.randrange(8)
    return bytes(b)


def target_message(rng, seconds, fnd):
    d = Deadline(seconds)
    stats = {'checks': 0}
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    Pp = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

    def expect(label, got, want_true, args):
        stats['checks'] += 1
        if got is not want_true:
            fnd.add('message', 'wrong answer' if got is not None else 'raised', label=label, want=want_true,
                    got=repr(got)[:100], args=repr(args)[:300])

    def call(fn, *a):
        try:
            return fn(*a)
        except BaseException as e:      # noqa: BLE001
            fnd.add('message', 'raised', fn=fn.__name__, error=repr(e)[:100], args=repr(a)[:300])
            return None

    hkeys = [hs.Key(rng.randbytes(32)) for _ in range(2)]
    while not d.over():
        sk = rng.randbytes(32)
        pk = xonly_pubkey(sk)
        ctx, msg = rand_ctx(rng), rand_msg(rng)
        h = M.message_hash(ctx, msg)
        sig = schnorr_sign(h, sk, rng.randbytes(32))
        expect('valid', call(M.verify, pk, ctx, msg, sig), True, (ctx, msg))
        # signature
        r, s = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
        bad_sigs = [mut_bytes(rng, sig), sig[:-1], sig + b'\0', bytes(64), sig[32:] + sig[:32],
                    sig[:32] + ((N - s) % N).to_bytes(32, 'big'), sig[:32] + (s + N).to_bytes(33, 'big')[-32:] if s + N < 2**256 else bytes(64),
                    Pp.to_bytes(32, 'big') + sig[32:], sig[:32] + N.to_bytes(32, 'big'), sig[:32] + bytes(32),
                    b'\xff' * 64, sig[:32] + b'\xff' * 32, (r ^ 1).to_bytes(32, 'big') + sig[32:], ((r + Pp) % 2**256).to_bytes(32, 'big') + sig[32:]]
        for b in bad_sigs:
            if b != sig:
                expect('bad-sig', call(M.verify, pk, ctx, msg, b), False, (b.hex(),))
        # public key
        for bad in (mut_bytes(rng, pk), bytes(32), Pp.to_bytes(32, 'big'), b'\xff' * 32, pk[:-1], pk + b'\0', xonly_pubkey(rng.randbytes(32)),
                    ((int.from_bytes(pk, 'big') + Pp) % 2**256).to_bytes(32, 'big')):
            if bad != pk:
                expect('bad-pk', call(M.verify, bad, ctx, msg, sig), False, (bad.hex(),))
        # context and message (valid and invalid forms)
        c2 = rand_ctx(rng)
        for bc in (c2, ctx[:-1], ctx + 'a', ctx.upper(), ctx + '\n', ctx + ' ', '', 'A' * 64, 'a' * 65, ctx + '\u00e9', ctx.replace(ctx[0], '\uff41', 1)):
            if bc != ctx:
                expect('bad-ctx', call(M.verify, pk, bc, msg, sig), False, (bc,))
        if len(ctx) > 1:       # shifting the boundary between context and message
            expect('ctx-boundary', call(M.verify, pk, ctx[:-1], ctx[-1] + msg, sig), False, (ctx,))
        expect('ctx-boundary2', call(M.verify, pk, ctx + msg[0], msg[1:] or 'x', sig), False, (ctx, msg))
        for bm in (msg + 'a', 'a' + msg, msg + ' ', ' ' + msg, msg.replace(msg[0], msg[0] + ' ', 1) if ' ' not in msg[:2] else msg + '  x',
                   msg + '\n', msg + '\u00e9', msg[:-1] or 'zz', msg.upper() if msg.upper() != msg else msg + 'A', msg + '\x00', msg + 'x' * 512,
                   msg.replace(' ', '  ', 1) if ' ' in msg else msg + '  y', rand_msg(rng), '', msg.encode() if False else msg[::-1] + 'q'):
            if bm != msg:
                expect('bad-msg', call(M.verify, pk, ctx, bm, sig), False, (bm,))
        # owner verify: both signatures over the same hash
        hk = rng.choice(hkeys)
        hsig = hs.sign(hk, h, rng.randbytes(16))
        expect('owner-valid', call(M.verify_owner_message, pk, hk.public, ctx, msg, sig, hsig), True, (ctx, msg))
        expect('owner-bad-hsig', call(M.verify_owner_message, pk, hk.public, ctx, msg, sig, mut_bytes(rng, hsig)), False, ())
        expect('owner-bad-sig', call(M.verify_owner_message, pk, hk.public, ctx, msg, mut_bytes(rng, sig), hsig), False, ())
        expect('owner-bad-hpk', call(M.verify_owner_message, pk, mut_bytes(rng, hk.public), ctx, msg, sig, hsig), False, ())
        expect('owner-other-hk', call(M.verify_owner_message, pk, hkeys[1 - hkeys.index(hk)].public, ctx, msg, sig, hsig), False, ())
        expect('owner-hsig-short', call(M.verify_owner_message, pk, hk.public, ctx, msg, sig, hsig[:-1]), False, ())
        expect('owner-hsig-of-other-msg', call(M.verify_owner_message, pk, hk.public, ctx, msg + 'z', sig, hsig), False, ())
        h2 = M.message_hash(ctx, msg + 'z')
        expect('owner-sig-of-other-msg', call(M.verify_owner, pk, hk.public, h, schnorr_sign(h2, sk, rng.randbytes(32)), hsig), False, ())
        expect('owner-hash-mut', call(M.verify_owner, pk, hk.public, mut_bytes(rng, h), sig, hsig), False, ())
        # replace
        gen = rng.choice([0, 1, 5, K.INDEX_MAX])
        ev = xonly_pubkey(rng.randbytes(32))
        rh = K.replace_hash(ctx, gen, ev)
        rs = schnorr_sign(rh, sk, rng.randbytes(32))
        rhs = hs.sign(hk, rh, rng.randbytes(16))
        expect('replace-valid', call(M.verify_replace, pk, ctx, gen, ev, rs), True, ())
        expect('owner-replace-valid', call(M.verify_owner_replace, pk, hk.public, ctx, gen, ev, rs, rhs), True, ())
        for g2 in (gen + 1, gen - 1, -1, 2**31, 2**32, 2**64, True, None, 'x', 1.0):
            if g2 != gen or isinstance(g2, (bool, float)):
                expect('replace-gen', call(M.verify_replace, pk, ctx, g2, ev, rs), False, (g2,))
                expect('owner-replace-gen', call(M.verify_owner_replace, pk, hk.public, ctx, g2, ev, rs, rhs), False, (g2,))
        for e2 in (mut_bytes(rng, ev), ev[:-1], ev + b'\0', b'', xonly_pubkey(rng.randbytes(32))):
            expect('replace-ev', call(M.verify_replace, pk, ctx, gen, e2, rs), False, (e2.hex(),))
            expect('owner-replace-ev', call(M.verify_owner_replace, pk, hk.public, ctx, gen, e2, rs, rhs), False, (e2.hex(),))
        for c3 in (c2, ctx + 'a', '', 'A', ctx + '\n'):
            if c3 != ctx:
                expect('replace-ctx', call(M.verify_replace, pk, c3, gen, ev, rs), False, (c3,))
                expect('owner-replace-ctx', call(M.verify_owner_replace, pk, hk.public, c3, gen, ev, rs, rhs), False, (c3,))
        expect('replace-bad-hsig', call(M.verify_owner_replace, pk, hk.public, ctx, gen, ev, rs, mut_bytes(rng, rhs)), False, ())
        # a message signature is not a replacement signature and vice versa
        expect('cross-msg-as-replace', call(M.verify_replace, pk, ctx, gen, ev, sig), False, ())
        expect('cross-replace-as-msg', call(M.verify, pk, ctx, msg, rs), False, ())
        # wrong argument types: must give False or raise nothing
        for _ in range(10):
            a = [pk, ctx, msg, sig]
            a[rng.randrange(4)] = junk(rng)
            r_ = call(M.verify, *a)
            stats['checks'] += 1
            if r_ is True:
                fnd.add('message', 'accepted junk-typed argument', args=repr(a)[:200])
    return stats


TARGETS = {'recognizer': target_recognizer, 'protocol': target_protocol, 'hashsig': target_hashsig,
           'message': target_message}


def run(target, seconds, seed):
    """Run one target (or all, splitting the time).  Returns (stats, findings)."""
    names = list(TARGETS) if target == 'all' else [target]
    fnd, stats = Findings(), {}
    for name in names:
        rng = random.Random(f'{seed}/{name}')
        fnd.seed = f'{seed}/{name}'
        stats[name] = TARGETS[name](rng, seconds / len(names), fnd)
    return stats, fnd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--seconds', type=float, default=30)
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--target', default='all', choices=['all', 'bits'] + list(TARGETS))
    a = ap.parse_args()
    if a.target == 'bits':
        fnd = Findings()
        stats = {'bits': hashsig_exhaustive_bits(random.Random(a.seed), a.seconds, fnd)}
    else:
        stats, fnd = run(a.target, a.seconds, a.seed)
    print(json.dumps(stats))
    seen = set()
    for f in fnd.items:
        key = (f['target'], f['what'], f.get('request') or f.get('fn') or f.get('label'))
        if key in seen:
            continue
        seen.add(key)
        print('FINDING', json.dumps(f, default=repr))
    print('findings: %d (%d distinct)' % (len(fnd.items), len(seen)))
    return 1 if fnd else 0


if __name__ == '__main__':
    sys.exit(main())
