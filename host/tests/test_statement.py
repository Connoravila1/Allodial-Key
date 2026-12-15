"""Statement format: the device's C parser against the independent Python
parser, on hand-written edge cases and on many random and mutated inputs.

Needs the sanitizer build of the C driver: host/tests/c/build.sh
"""

import json
import os
import random
import subprocess
import unittest

from authority import cbor
from authority.statement import (CAVEAT_EQ, CAVEAT_MAX, CAVEAT_ONEOF, Caveat, Grant, Intent, StatementError,
                                 parse)

HERE = os.path.dirname(__file__)
CLI = os.path.join(HERE, '..', 'build', 'statement_cli')

PK = bytes.fromhex('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')


# Text layout as the device draws it, from the font file itself (independent
# of the generated table the C code uses)
def _font_metrics():
    import re
    src = open(os.path.join(HERE, '..', '..', 'main', 'fonts', 'DejaVuSans18.c')).read()
    body = src[src.index('tft_Dejavu18[] = {') + 18:]
    body = re.sub(r'//[^\n]*', '', body[:body.index('};')])
    d = [int(x, 16) for x in re.findall(r'0x[0-9A-Fa-f]+', body)]
    i, m = 4, {}
    while d[i] != 0xFF:
        code, _, w, h, _, xd = d[i:i + 6]
        m[chr(code)] = (xd, max(w, xd) + 1)
        i += 6 + ((w * h - 1) // 8 + 1 if w else 0)
    return m


FONT = _font_metrics()
TEXT_WIDTH, TEXT_LINES = 228, 5


def screen_lines(text):
    x, lines = 0, 1
    for ch in text:
        if ch == '\n':
            lines, x = lines + 1, 0
            continue
        xd, adv = FONT[ch]
        if x + xd > TEXT_WIDTH - 1:
            lines, x = lines + 1, 0
        x += adv
    return lines


def run_c(inputs):
    """Parse each input with the device's C code; returns parsed JSON per input."""
    if not os.path.exists(CLI):
        raise unittest.SkipTest('run host/tests/c/build.sh first')
    data = ''.join(b.hex() + '\n' for b in inputs)
    out = subprocess.run([CLI], input=data, capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        raise AssertionError(f'C driver crashed: {out.stderr[-3000:]}')
    lines = out.stdout.splitlines()
    assert len(lines) == len(inputs)
    return [json.loads(x) for x in lines]


def py_view(data):
    """Python parser result in the same shape as the C driver prints (minus pages)."""
    try:
        s = parse(data)
    except StatementError as e:
        return {'ok': False, 'err': str(e)}
    v = {'ok': True, 'type': s.type, 'context': s.context, 'index': s.key_index}
    if isinstance(s, Intent):
        v.update(action=s.action, fields=[list(p) for p in s.fields], expires=s.expires,
                 nonce=s.nonce.hex() if s.nonce is not None else None)
    else:
        v.update(delegate=s.delegate.hex(), name=s.name, actions=s.actions,
                 caveats=[[c.op, c.field, c.value] for c in s.caveats], expires=s.expires, depth=s.depth,
                 parent=s.parent.hex() if s.parent is not None else None)
    return v


def good_intent(**kw):
    d = dict(context='bank.example', action='pay', fields=[('amount', '400 USD'), ('to', 'Acme Travel')],
             expires=1766000000, nonce=b'\x01' * 16)
    d.update(kw)
    return Intent(**d)


def good_grant(**kw):
    d = dict(context='bank.example', delegate=PK, name='travel agent', actions=['pay', 'quote'],
             caveats=[Caveat(CAVEAT_MAX, 'amount_usd', 400), Caveat(CAVEAT_EQ, 'to', 'Acme Travel'),
                      Caveat(CAVEAT_ONEOF, 'class', ['economy', 'premium'])],
             expires=1766000000, depth=1)
    d.update(kw)
    return Grant(**d)


def raw(m):
    """Encode a map without the builder's validation (to make bad statements)."""
    return cbor.encode(m)


# ---- hand-written cases --------------------------------------------------

BAD = {
    # labels may not fake the "label:\nvalue" boundary
    'colon in field label': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount: 500 USD. note', 'x']]}),
    'colon in caveat field': raw({0: 2, 1: 'a', 2: 0, 3: b'\x02' * 32, 4: 'n', 5: ['x'], 6: [[2, 'to:', 'b']],
                                  7: 5}),
    # structure
    'empty': b'',
    'not a map': cbor.encode([0, 1, 2]),
    'too few keys': raw({0: 1, 1: 'a'}),
    'trailing byte': good_intent().encode() + b'\x00',
    'indefinite map': b'\xbf\x00\x01\x01\x61a\x02\x00\x03\x61x\xff',
    'indefinite text': bytes.fromhex('a4000101') + b'\x7f\x61a\xff' + bytes.fromhex('0200') + bytes.fromhex('036178'),
    'non-shortest uint (type)': bytes.fromhex('a4001801') + bytes.fromhex('016161020003617a'),
    'non-shortest key': bytes.fromhex('a4180001') + bytes.fromhex('016161020003617a'),
    'non-shortest text length': bytes.fromhex('a40001017801') + b'a' + bytes.fromhex('020003617a'),
    'non-shortest index 2-byte': bytes.fromhex('a400010161610219000503617a'),
    'reserved additional info': bytes.fromhex('a400010161610 21c'.replace(' ', '')) + b'\x03\x61z',
    'negative int index': bytes.fromhex('a4000101616102200361') + b'z',
    'float index': bytes.fromhex('a4000101616102f93c0003617a'),
    'tagged value': bytes.fromhex('a400010161610200') + bytes.fromhex('03c1617a'),
    'bool value': raw({0: 1, 1: 'a', 2: 0, 3: True}),
    'null value': raw({0: 1, 1: 'a', 2: 0, 3: None}),
    'text keys': raw({'type': 1, 'context': 'a', 'index': 0, 'action': 'x'}),
    'unknown type': raw({0: 3, 1: 'a', 2: 0, 3: 'x'}),
    'type 0': raw({0: 0, 1: 'a', 2: 0, 3: 'x'}),
    # key order / duplicates / unknown keys
    'keys out of order': bytes.fromhex('a400010161610200') + bytes.fromhex('0500') + bytes.fromhex('03617a'),
    'duplicate key': bytes.fromhex('a5000101616102000361780361') + b'y',
    'unknown intent key': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 7: 1}),
    'key 32': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 32: 1}),
    'grant key on intent': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 8: 1}),
    'missing action': raw({0: 1, 1: 'a', 2: 0, 5: 100}),
    'missing grant expiry': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay']}),
    'missing grant delegate': raw({0: 2, 1: 'a', 2: 0, 4: 'n', 5: ['pay'], 7: 5}),
    # context
    'empty context': raw({0: 1, 1: '', 2: 0, 3: 'x'}),
    'uppercase context': raw({0: 1, 1: 'Bank.example', 2: 0, 3: 'x'}),
    'space in context': raw({0: 1, 1: 'bank example', 2: 0, 3: 'x'}),
    'unicode context': raw({0: 1, 1: 'b\u0430nk.example', 2: 0, 3: 'x'}),
    'context too long': raw({0: 1, 1: 'a' * 65, 2: 0, 3: 'x'}),
    'context as bytes': raw({0: 1, 1: b'bank', 2: 0, 3: 'x'}),
    'index too big': raw({0: 1, 1: 'a', 2: 0x80000000, 3: 'x'}),
    # action
    'uppercase action': raw({0: 1, 1: 'a', 2: 0, 3: 'Pay'}),
    'action with space': raw({0: 1, 1: 'a', 2: 0, 3: 'pay now'}),
    'action too long': raw({0: 1, 1: 'a', 2: 0, 3: 'x' * 33}),
    # display text
    'field leading space': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [[' amount', '1']]}),
    'field trailing space': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1 ']]}),
    'field double space': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1  USD']]}),
    'field newline': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1\nUSD']]}),
    'field tab': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1\tUSD']]}),
    'field DEL': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1\x7f']]}),
    'field unicode': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '1\u00a0USD']]}),
    'field empty value': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['amount', '']]}),
    'field empty label': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['', '1']]}),
    'field label too long': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['l' * 21, '1']]}),
    'field value too long': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['l', 'v' * 65]]}),
    'duplicate field label': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['to', 'a'], ['to', 'b']]}),
    'empty fields array': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: []}),
    'too many fields': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [[f'f{i}', 'v'] for i in range(11)]}),
    'field triple': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['a', 'b', 'c']]}),
    'expiry zero': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 5: 0}),
    'expiry huge': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 5: 1 << 40}),
    'nonce short': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 6: b'1234567'}),
    'nonce long': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 6: b'1' * 65}),
    'nonce as text': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 6: '12345678'}),
    # grants
    'delegate 33 bytes': raw({0: 2, 1: 'a', 2: 0, 3: b'\x02' + PK, 4: 'n', 5: ['pay'], 7: 5}),
    'no actions': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: [], 7: 5}),
    'duplicate action': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay', 'pay'], 7: 5}),
    'too many actions': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: [f'a{i}' for i in range(9)], 7: 5}),
    'unknown caveat op': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[4, 'f', 1]], 7: 5}),
    'caveat max as text': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[1, 'f', '1']], 7: 5}),
    'caveat eq as int': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[2, 'f', 1]], 7: 5}),
    'caveat oneof single': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[3, 'f', ['a']]], 7: 5}),
    'caveat oneof dup': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[3, 'f', ['a', 'a']]], 7: 5}),
    'caveat two items': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 6: [[1, 'f']], 7: 5}),
    'depth zero': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 7: 5, 8: 0}),
    'depth four': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 7: 5, 8: 4}),
    'parent short': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 7: 5, 9: b'\x00' * 31}),
    'name too long': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n' * 33, 5: ['pay'], 7: 5}),
    'over 1024 bytes': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'],
                            6: [[3, f'f{i}', [f'{j}' + 'v' * 63 for j in range(8)]] for i in range(3)], 7: 5}),
}

GOOD = {
    'minimal intent': raw({0: 1, 1: 'a', 2: 0, 3: 'x'}),
    'full intent': good_intent().encode(),
    'intent max sizes': Intent(context='c' * 64, action='a' * 32, key_index=0x7FFFFFFF,
                               fields=[(f'{i}' + 'l' * 19, 'v' * 64) for i in range(10)][:10],
                               expires=0xFFFFFFFFFF, nonce=b'n' * 64).encode() if False else
    raw({0: 1, 1: 'c' * 64, 2: 0x7FFFFFFF, 3: 'a' * 32, 4: [[f'{i}' + 'l' * 19, 'v' * 64] for i in range(10)],
         5: 0xFFFFFFFFFF}),
    'full grant': good_grant().encode(),
    'grant with parent': good_grant(parent=b'\x11' * 32, depth=0).encode(),
    'minimal grant': raw({0: 2, 1: 'a', 2: 0, 3: PK, 4: 'n', 5: ['pay'], 7: 1}),
    'display punctuation': raw({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['"q"', '\\ ~!@#$%^&*()_+{}|:<>?']]}),
    'big index uint32': raw({0: 1, 1: 'a', 2: 0x10000, 3: 'x'}),
}


class HandWritten(unittest.TestCase):
    def test_bad_rejected_by_both(self):
        names = list(BAD)
        c = run_c([BAD[n] for n in names])
        for n, cv in zip(names, c):
            with self.subTest(case=n):
                self.assertFalse(cv['ok'], f'C accepted {n}')
                self.assertFalse(py_view(BAD[n])['ok'], f'Python accepted {n}')

    def test_good_accepted_identically(self):
        names = list(GOOD)
        c = run_c([GOOD[n] for n in names])
        for n, cv in zip(names, c):
            with self.subTest(case=n):
                self.assertTrue(cv['ok'], f'C rejected {n}: {cv.get("err")}')
                pv = py_view(GOOD[n])
                self.assertTrue(pv['ok'], f'Python rejected {n}: {pv.get("err")}')
                pages = cv.pop('pages')
                self.assertEqual(cv, pv)
                self.assertEqual(cbor.encode(parse(GOOD[n]).to_map()), GOOD[n])  # canonical round trip
                HandWritten.check_pages(self, pages)

    def check_pages(self, pages):
        self.assertGreaterEqual(len(pages), 2)
        self.assertTrue(pages[-1][0] == 'Confirm')
        for title, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(len(title), 12)
            self.assertTrue(all(ch == '\n' or 0x20 <= ord(ch) <= 0x7E for ch in body))
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)

    def test_long_values_continue_not_clip(self):
        wide = 'W' * 64
        i = Intent(context='m' * 64, action='w' * 32, fields=[('W' * 20, wide), ('note', 'i' * 64)],
                   expires=2_000_000_000, nonce=b'\xab' * 32)
        g = Grant(context='w' * 64, delegate=PK, name='W' * 32, actions=['m' * 32],
                  caveats=[Caveat(CAVEAT_ONEOF, 'W' * 20, ['W' * 64, 'M' * 64])], expires=2_000_000_000)
        for st, values in [(i, {'Action': 'w' * 32, 'At': 'm' * 64, 'W' * 20: wide, 'note': 'i' * 64}),
                           (g, {'Give access to': 'W' * 32, 'At': 'w' * 64, 'They may': 'm' * 32,
                                'W' * 20 + ' may be': 'W' * 64, 'W' * 20 + ' or': 'M' * 64})]:
            pages = run_c([st.encode()])[0]['pages']
            HandWritten.check_pages(self, pages)
            got = {}
            for _, body in pages:
                head, _, rest = body.partition(':\n')
                head = head.removesuffix(' (cont.)')
                got[head] = got.get(head, '') + rest
            for head, value in values.items():
                self.assertEqual(got.get(head), value, head)
            self.assertGreater(len(pages), len(values) + 2)  # some values needed continuation pages

    def test_device_refuses_parent(self):
        # The C driver allows parents (software rule); the device call path passes false.
        with self.assertRaises(StatementError):
            parse(good_grant(parent=b'\x11' * 32, depth=0).encode(), allow_parent=False)

    def test_pages_show_everything(self):
        g = good_grant()
        pages = run_c([g.encode()])[0]['pages']
        text = '\n'.join(b for _, b in pages)
        for must in ['travel agent', 'bank.example', 'pay', 'quote', 'amount_usd at most:\n400',
                     'to must be:\nAcme Travel', 'class may be:\neconomy', 'class or:\npremium', '1 level deep',
                     PK.hex()[:8], 'Ends:\n2025-12-17']:
            self.assertIn(must, text)
        i = good_intent()
        text = '\n'.join(b for _, b in run_c([i.encode()])[0]['pages'])
        for must in ['Action:\npay', 'At:\nbank.example', 'amount:\n400 USD', 'to:\nAcme Travel', 'Valid until:\n2025-12-17']:
            self.assertIn(must, text)

    def test_time_format_matches_python(self):
        import datetime
        rnd = random.Random(7)
        times = [1, 59, 86399, 86400, 951782400, 1709164800, 4102444800, 253402300799, 0xFFFFFFFFFF] + \
                [rnd.randrange(1, 0xFFFFFFFFFF) for _ in range(300)]
        stmts = [raw({0: 1, 1: 'a', 2: 0, 3: 'x', 5: t}) for t in times]
        for t, cv in zip(times, run_c(stmts)):
            body = next(b for _, b in cv['pages'] if b.startswith('Valid until'))
            got = ' '.join(body.split('\n')[1:])
            if t <= 253402300799:  # Python datetime stops at year 9999
                want = datetime.datetime.fromtimestamp(t, datetime.UTC).strftime('%Y-%m-%d %H:%M:%S UTC')
                self.assertEqual(got, want, t)
            else:
                self.assertRegex(got, r'^\d{5}-\d\d-\d\d \d\d:\d\d:\d\d UTC$')


# ---- random and mutated --------------------------------------------------

ALPH_CTX = 'abcdefghijklmnopqrstuvwxyz0123456789._:/@-'
ALPH_ACT = 'abcdefghijklmnopqrstuvwxyz0123456789._-'


def rtext(r, alph, lo, hi):
    return ''.join(r.choice(alph) for _ in range(r.randint(lo, hi)))


def rdisplay(r, lo, hi):
    while True:
        s = ''.join(chr(r.randint(0x20, 0x7E)) for _ in range(r.randint(lo, hi)))
        s = ' '.join(s.split())
        if lo <= len(s) <= hi:
            return s


def random_statement(r):
    if r.random() < 0.5:
        fields = []
        labels = set()
        for _ in range(r.randint(0, 10)):
            lab = rdisplay(r, 1, 20).replace(':', ';')
            if lab not in labels:
                labels.add(lab)
                fields.append((lab, rdisplay(r, 1, 64)))
        return Intent(context=rtext(r, ALPH_CTX, 1, 64), action=rtext(r, ALPH_ACT, 1, 32), fields=fields,
                      key_index=r.choice([0, 1, r.randrange(0x80000000)]),
                      expires=r.choice([None, r.randrange(1, 0xFFFFFFFFFF)]),
                      nonce=r.choice([None, os.urandom(r.randint(8, 64))])).encode()
    cavs = []
    for _ in range(r.randint(0, 8)):
        op = r.choice([CAVEAT_MAX, CAVEAT_EQ, CAVEAT_ONEOF])
        if op == CAVEAT_MAX:
            v = r.choice([0, 1, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1, r.randrange(2**64)])
        elif op == CAVEAT_EQ:
            v = rdisplay(r, 1, 64)
        else:
            v = list(dict.fromkeys(rdisplay(r, 1, 64) for _ in range(r.randint(2, 8))))
            if len(v) < 2:
                v.append(v[0] + 'x')
        cavs.append(Caveat(op, rdisplay(r, 1, 20).replace(':', ';'), v))
    return Grant(context=rtext(r, ALPH_CTX, 1, 64), delegate=os.urandom(32), name=rdisplay(r, 1, 32),
                 actions=list(dict.fromkeys(rtext(r, ALPH_ACT, 1, 32) for _ in range(r.randint(1, 8)))),
                 caveats=cavs, expires=r.randrange(1, 0xFFFFFFFFFF), depth=r.randint(0, 3),
                 key_index=r.choice([0, r.randrange(0x80000000)]),
                 parent=r.choice([None, os.urandom(32)])).encode()


def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.randint(1, 3)):
        if not b:
            b.append(r.randrange(256))
            continue
        i = r.randrange(len(b))
        op = r.randrange(6)
        if op == 0:
            b[i] ^= 1 << r.randrange(8)
        elif op == 1:
            b[i] = r.randrange(256)
        elif op == 2:
            del b[i:i + r.randint(1, 4)]
        elif op == 3:
            b.insert(i, r.randrange(256))
        elif op == 4:
            b[i] = (b[i] + r.choice([1, -1])) % 256
        else:
            del b[i:]
    return bytes(b)


class Differential(unittest.TestCase):
    N = int(os.environ.get('DIFF_N', '3000'))

    def test_random_valid(self):
        r = random.Random(1)
        stmts = []
        while len(stmts) < self.N:
            try:
                stmts.append(random_statement(r))
            except StatementError:
                pass  # e.g. over 1024 bytes: the builder refuses it
        for b, cv in zip(stmts, run_c(stmts)):
            self.assertTrue(cv['ok'], (b.hex(), cv))
            pages = cv.pop('pages')
            self.assertEqual(cv, py_view(b))
            HandWritten.check_pages(self, pages)

    def test_mutated(self):
        r = random.Random(2)
        base = []
        while len(base) < 200:
            try:
                base.append(random_statement(r))
            except StatementError:
                pass
        base += list(GOOD.values())
        inputs = [mutate(r, r.choice(base)) for _ in range(self.N * 5)]
        accepted = 0
        for b, cv in zip(inputs, run_c(inputs)):
            pv = py_view(b)
            self.assertEqual(cv['ok'], pv['ok'], (b.hex(), cv.get('err'), pv.get('err')))
            if cv['ok']:
                accepted += 1
                cv.pop('pages')
                self.assertEqual(cv, pv, b.hex())
                self.assertEqual(cbor.encode(parse(b).to_map()), b)  # anything accepted is canonical
        self.assertGreater(accepted, 0)


if __name__ == '__main__':
    unittest.main()
