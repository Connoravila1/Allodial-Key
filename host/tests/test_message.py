"""The device's message rules and screens, checked against the Python side.

  * the C validators (main/authority_message.c, built with ASan/UBSan by
    tests/c/build.sh) and the Python ones accept exactly the same inputs
  * every page of every valid input fits the screen, by a layout computed
    here from the font file itself
  * no displayed line starts or ends with a space, and the lines read back as
    exactly the context and the message
"""

import json
import os
import random
import re
import subprocess
import unittest

from authority.message import MESSAGE_MAX, context_valid, message_hash, message_valid
from authority import screen
from authority.screen import message_pages

HERE = os.path.dirname(__file__)
CLI = os.path.join(HERE, '..', 'build', 'message_cli')


def _font_metrics():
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
    """Lines the device's display code uses to draw text (it wraps by character)."""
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


def _hex(v):
    if v is None:
        return '-'
    v = v if isinstance(v, bytes) else v.encode('latin-1')
    return (v or b'\0').hex()  # empty goes over as a single NUL byte (invalid either way)


def run_req(reqs):
    """reqs: [(kind, wallet, generation, context or None, message or None)]"""
    lines = [f'{k} {w} {g} {_hex(c)} {_hex(m)}\n' for k, w, g, c, m in reqs]
    r = subprocess.run([CLI], input=''.join(lines), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f'C driver failed: {r.stderr[:500]}')
    return [json.loads(line) for line in r.stdout.splitlines()]


def run_c(cases):
    """Sign requests: [(context, wallet, message)], each text as str or bytes."""
    return run_req([(screen.SIGN, w, 0, c, m) for c, w, m in cases])


GOOD_CONTEXTS = ['a', 'bank.example', 'ssh://me@host', 'x' * 64, 'm' * 64, 'agent:homelab/1', '0-9._:/@-']
BAD_CONTEXTS = [b'', 'Bank.example', 'a b', 'x' * 65, 'caf\xe9', 'a\n', 'a+b', 'é'.encode(), 'bаnk'.encode()]
GOOD_MESSAGES = ['a', 'Pay 400 USD to Acme Travel', 'W' * 512, 'i' * 512, ('ab cd ' * 85).strip(), 'x y',
                 '!"#$%&\'()*+,-./0123456789:;<=>?@[\\]^_`{|}~', 'Log in to bank.example at 2026-12-15 09:00 UTC']
BAD_MESSAGES = [b'', ' lead', 'trail ', 'two  spaces', 'line\nbreak', 'tab\there', 'x' * 513, 'caf\xe9',
                'nul\x00', 'del\x7f', ' ', '  ']


class Rules(unittest.TestCase):
    def test_hand_cases(self):
        cases = [(c, 0, 'm') for c in GOOD_CONTEXTS + BAD_CONTEXTS] + \
                [('ctx', 0, m) for m in GOOD_MESSAGES + BAD_MESSAGES]
        for (c, _, m), cv in zip(cases, run_c(cases)):
            with self.subTest(context=c, message=m):
                pc = context_valid(c) if isinstance(c, str) else False
                pm = message_valid(m) if isinstance(m, str) else False
                self.assertEqual(cv['ctx_ok'], pc)
                self.assertEqual(cv['msg_ok'], pm)
        for c in GOOD_CONTEXTS:
            self.assertTrue(context_valid(c), c)
        for m in GOOD_MESSAGES:
            self.assertTrue(message_valid(m), m)
        for c in BAD_CONTEXTS:
            self.assertFalse(context_valid(c) if isinstance(c, str) else False, c)
        for m in BAD_MESSAGES:
            self.assertFalse(message_valid(m) if isinstance(m, str) else False, m)

    def test_random_agree(self):
        r = random.Random(5)
        alph = 'abcxyz09._:/@-A +\t\n\x00\xe9'
        cases = []
        for _ in range(int(os.environ.get('DIFF_N', '6000'))):
            c = ''.join(r.choice(alph) for _ in range(r.randint(0, 66)))
            m = ''.join(r.choice(alph + 'WMil' * 3) for _ in range(r.choice([r.randint(0, 12), r.randint(500, 515)])))
            cases.append((c, r.choice([0, 1, 2**31 - 1]), m))
        for (c, _, m), cv in zip(cases, run_c(cases)):
            self.assertEqual(cv['ctx_ok'], context_valid(c), repr(c))
            self.assertEqual(cv['msg_ok'], message_valid(m), repr(m))

    def test_hash_inputs_are_unambiguous(self):
        # Context length is in the hash, so moving characters between context
        # and message changes it
        self.assertNotEqual(message_hash('ab', 'c'), message_hash('a', 'bc'))


class Pages(unittest.TestCase):
    def check(self, context, wallet, message, pages):
        # The host's copy of the layout predicts the device's pages exactly
        py = message_pages(context, wallet, message, bytes.fromhex('deadbeef') + bytes(28))
        self.assertEqual(pages, None if py is None else [list(p) for p in py])
        if pages is None:
            return
        self.assertEqual(pages[-1][0], 'Confirm')
        got_ctx = got_msg = ''
        for title, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
            lines = body.split('\n')
            for ln in lines:
                # the device draws each line exactly as given: never wrapped again
                self.assertEqual(screen_lines(ln), 1, body)
            if title == 'Sign' and lines[0].startswith('Sign for'):
                got_ctx += ''.join(lines[1:])
            if title == 'Message':
                self.assertIn(lines[0], ('Message:', 'Message (cont.):'))
                for ln in lines[1:]:
                    self.assertTrue(ln and ln[0] != ' ' and ln[-1] != ' ', body)
                got_msg += ''.join(lines[1:])
        self.assertEqual(got_ctx, context)
        self.assertEqual(got_msg, message)
        if wallet:
            self.assertIn(f'In wallet:\n#{wallet}', [b for _, b in pages])

    def test_hand_cases(self):
        cases = [(c, i, m) for c in GOOD_CONTEXTS for m in GOOD_MESSAGES for i in (0, 7)]
        for (c, i, m), cv in zip(cases, run_c(cases)):
            self.check(c, i, m, cv['pages'])
            self.assertIsNotNone(cv['pages'], m)

    def test_random(self):
        r = random.Random(9)
        printable = ''.join(chr(x) for x in range(0x20, 0x7F))
        cases = []
        while len(cases) < int(os.environ.get('PAGES_N', '3000')):
            n = r.choice([r.randint(1, 40), r.randint(1, MESSAGE_MAX), MESSAGE_MAX])
            m = ''.join(r.choice(r.choice([printable, 'WM@ ', 'il.,; ', 'a ', 'ab  '])) for _ in range(n))
            m = ' '.join(m.split())
            if message_valid(m):
                cases.append(('ctx' + str(len(cases)), r.choice([0, 3]), m))
        for (c, i, m), cv in zip(cases, run_c(cases)):
            self.assertTrue(cv['msg_ok'])
            self.check(c, i, m, cv['pages'])

    def test_spaces_never_hidden(self):
        # "foo bar" and "foobar" must look different: with the space inside a
        # line it is a visible gap; a line never starts or ends with it
        for m in ['ab ' * 169 + 'end', 'WW ' * 170, 'iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii i' * 13]:
            m = m.strip()
            pages = run_c([('ctx', 0, m)])[0]['pages']
            self.assertIsNotNone(pages, m)
            self.check('ctx', 0, m, pages)

    def test_refuses_text_without_safe_breaks(self):
        # Single characters between spaces leave no break point that does not
        # touch a space: shown, "a b" wrapped at the space would look like "ab"
        for m in ['a b ' * 40 + 'a', 'W ' * 30 + 'W']:
            cv = run_c([('ctx', 0, m)])[0]
            self.assertTrue(cv['msg_ok'])
            self.assertIsNone(cv['pages'], m)
            self.check('ctx', 0, m, None)
        # Short enough for one line: fine
        cv = run_c([('ctx', 0, 'a b c d')])[0]
        self.check('ctx', 0, 'a b c d', cv['pages'])
        self.assertIsNotNone(cv['pages'])


class OtherScreens(unittest.TestCase):
    """Share key, replace, watch-only and everyday screens: C and Python agree
    page for page, every page fits, and the context reads back exactly."""

    HEADS = {screen.SHARE_KEY: 'Share key for', screen.REPLACE: 'Replace for'}

    def check(self, req, pages):
        k, w, g, c, _ = req
        py = screen.pages(k, wallet=w, generation=g, context=c, hash32=bytes.fromhex('deadbeef'))
        self.assertEqual(pages, None if py is None else [list(p) for p in py])
        self.assertIsNotNone(pages, req)
        self.assertEqual(pages[-1][0], 'Confirm')
        got = ''
        for _, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
            lines = body.split('\n')
            for ln in lines:
                self.assertEqual(screen_lines(ln), 1, body)
            if k in self.HEADS and lines[0] in (self.HEADS[k] + ':', self.HEADS[k] + ' (cont.):'):
                got += ''.join(lines[1:])
        if k in self.HEADS:
            self.assertEqual(got, c)
        if w and k in self.HEADS:
            self.assertIn(f'In wallet:\n#{w}', [b for _, b in pages])
        if k in (screen.REPLACE, screen.EVERYDAY):
            self.assertTrue(any(f'generation:\n#{g}' in b for _, b in pages))

    def test_all_kinds(self):
        r = random.Random(4)
        reqs = []
        for k in (screen.SHARE_KEY, screen.REPLACE, screen.WATCHONLY, screen.EVERYDAY):
            for c in GOOD_CONTEXTS:
                for w, g in [(0, 0), (1, 1), (2**31 - 1, 2**31 - 1), (r.randrange(2**31), r.randrange(2**31))]:
                    reqs.append((k, w, g, c if k in self.HEADS else None, None))
        for req, cv in zip(reqs, run_req(reqs)):
            with self.subTest(req=req):
                self.check(req, cv['pages'])


if __name__ == '__main__':
    unittest.main()
