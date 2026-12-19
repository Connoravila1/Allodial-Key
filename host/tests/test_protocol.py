"""The recognizer protocol (docs/PROTOCOL.md): stories with a software holder against
the reference recognizer, over HTTP too, and with a device when DEVICE is set.

  python3 -m unittest tests.test_protocol
  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_protocol    (adds the device story; debug build)
"""

import copy
import json
import os
import tempfile
import threading
import unittest

from authority import hashsig
from authority import keys as K
from authority import protocol as P
from authority.holder import DeviceHolder, HolderError, SoftwareHolder
from authority.recognizer import Recognizer
from authority.message import message_hash
from authority.secp import xonly_pubkey
from authority.server import Client, make_server

CTX = 'shop.example'
MNEMONIC = 'abandon ' * 11 + 'about'
SEED = K.bip39_seed(MNEMONIC)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def with_sig(body, **fields):
    """The body with the first signature's fields changed (a field set to None is dropped)."""
    sig = {k: v for k, v in dict(body['sigs'][0], **fields).items() if v is not None}
    return dict(body, sigs=[sig] + body['sigs'][1:])


def flip(hexstr):
    """Corrupt one byte, keep the length."""
    return ('0' if hexstr[0] != '0' else '1') + hexstr[1:]


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.rec = Recognizer(CTX, now=self.clock)
        self.h = SoftwareHolder(SEED)

    def info(self):
        return self.rec.info()

    def signup(self, h=None):
        r = self.rec.signup((h or self.h).signup(self.info(), CTX))
        self.assertEqual(r, {'ok': True, 'account': (h or self.h)._account_id(CTX)})

    def refused(self, r, reason=None):
        self.assertFalse(r['ok'], r)
        if reason:
            self.assertIn(reason, r['error'])

    def acct(self, h=None):
        return self.rec.accounts[(h or self.h)._account_id(CTX)]


class Basics(Base):
    def test_signup_then_signin(self):
        self.signup()
        a = self.acct()
        self.assertEqual(a['everyday'], K.everyday_pubkey(SEED, 0, 0, CTX).hex())
        self.assertEqual(self.rec.signin(self.h.signin(self.info(), CTX)), {'ok': True})

    def test_random_mnemonic(self):
        m = K.new_mnemonic()
        self.assertTrue(K.mnemonic_valid(m))
        h = SoftwareHolder(K.bip39_seed(m))
        self.signup(h)
        self.assertTrue(self.rec.signin(h.signin(self.info(), CTX))['ok'])

    def test_duplicate_signup(self):
        self.signup()
        self.refused(self.rec.signup(self.h.signup(self.info(), CTX)), 'exists')

    def test_two_accounts(self):
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        self.signup()
        self.signup(other)
        self.assertEqual(len(self.rec.accounts), 2)

    def test_signin_unknown_account(self):
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'unknown account')

    def test_challenge_single_use(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        self.assertTrue(self.rec.signin(body)['ok'])
        self.refused(self.rec.signin(body), 'unknown challenge')

    def test_challenge_expires(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        self.clock.t += P.CHALLENGE_TTL + 1
        self.refused(self.rec.signin(body), 'expired')
        body = self.h.signin(self.info(), CTX)
        self.clock.t += P.CHALLENGE_TTL
        self.assertTrue(self.rec.signin(body)['ok'])

    def test_unknown_challenge(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        body['challenge'] = os.urandom(16).hex()
        self.refused(self.rec.signin(body), 'unknown challenge')

    def test_signup_challenge_single_use(self):
        body = self.h.signup(self.info(), CTX)
        self.assertTrue(self.rec.signup(body)['ok'])
        self.refused(self.rec.signup(body))

    def test_wrong_context_refused_by_holder(self):
        other = Recognizer('evil.example', now=self.clock)
        with self.assertRaises(HolderError):
            self.h.signup(other.info(), CTX)
        with self.assertRaises(HolderError):
            self.h.signin({'context': CTX, 'challenge': '00' * 16}, 'shop.example.evil')
        with self.assertRaises(HolderError):
            self.h.signup({'challenge': '00' * 16}, CTX)
        with self.assertRaises(HolderError):
            self.h.signup({'context': 'Bad Context', 'challenge': '00' * 16}, 'Bad Context')
        self.assertEqual(self.h.chains, {})

    def test_other_context_signature_refused(self):
        # a signature made for another context does not verify here
        other = Recognizer('evil.example', now=self.clock)
        body = self.h.signup(other.info(), 'evil.example')
        body['challenge'] = self.info()['challenge']
        self.refused(self.rec.signup(body))

    def test_tampered_signup(self):
        info = self.info()
        good = self.h.signup(info, CTX)
        bad_keys = lambda f: [dict(good['keys'][0], **{f: flip(good['keys'][0][f])})]      # noqa: E731
        for field, bad in (('everyday', flip(good['everyday'])), ('generation', 1),
                           ('keys', bad_keys('curve')), ('keys', bad_keys('hash'))):
            body = dict(good, **{field: bad})
            body['challenge'] = self.rec.info()['challenge']
            self.refused(self.rec.signup(body))
        self.assertEqual(self.rec.accounts, {})

    def test_each_owner_half_alone_is_not_enough(self):
        good = self.h.signup(self.info(), CTX)
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        info = self.info()
        mine = self.h.signup(info, CTX)
        theirs = other.signup(info, CTX)
        for name, body in (
                ('bad curve sig', with_sig(mine, sig=flip(mine['sigs'][0]['sig']))),
                ('bad hash sig', with_sig(mine, hash_sig=flip(mine['sigs'][0]['hash_sig']))),
                ('other curve sig', with_sig(mine, sig=theirs['sigs'][0]['sig'])),
                ('other hash sig', with_sig(mine, hash_sig=theirs['sigs'][0]['hash_sig'])),
                ('missing curve sig', with_sig(mine, sig=None)),
                ('missing hash sig', with_sig(mine, hash_sig=None)),
                ('empty hash sig', with_sig(mine, hash_sig='')),
                ('zero curve sig', with_sig(mine, sig='00' * 64)),
                ('no sigs', dict(mine, sigs=[])),
                ('no slot', with_sig(mine, slot=None))):
            with self.subTest(name):
                self.refused(self.rec.signup(dict(body, challenge=mine['challenge'])))
                self.rec.challenges[mine['challenge']] = self.clock()   # keep the challenge live between tries
        self.assertEqual(self.rec.accounts, {})
        self.assertTrue(self.rec.signup(mine)['ok'])
        self.assertEqual(good['keys'], mine['keys'])

    def test_relayed_signup_cannot_swap_the_hash_key(self):
        """Someone relaying a sign-up keeps the curve signature and attaches
        their own hash key, with a valid hash signature over the same text."""
        mine = self.h.signup(self.info(), CTX)
        theirs = K.owner_hash_key(K.bip39_seed(K.new_mnemonic()), 0, CTX)
        statement = P.signup_statement(K.key_set([(bytes.fromhex(mine['keys'][0]['curve']), theirs.public)], 1),
                                       bytes.fromhex(mine['everyday']), mine['generation'],
                                       bytes.fromhex(mine['challenge']))
        forged = hashsig.sign(theirs, message_hash(CTX, statement), os.urandom(16))
        # their key set and their hash signature, with my curve signature (made over my key set's statement)
        self.refused(self.rec.signup(dict(mine, keys=[dict(mine['keys'][0], hash=theirs.public.hex())],
                                          sigs=[dict(mine['sigs'][0], hash_sig=forged.hex())])))
        self.assertEqual(self.rec.accounts, {})

    def test_malformed_never_raises(self):
        self.signup()
        for name in P.REQUESTS:
            for body in (None, [], 'x', 7, {}, {'account': 5}, {'account': 'zz' * 32}, {'account': None, 'value': {}},
                         {'keys': 5}, {'keys': [None]}, {'account': '00' * 32, 'sigs': 5}):
                self.refused(self.rec.handle(name, body))
        self.refused(self.rec.handle('nope', {}))
        good = self.h.signin(self.info(), CTX)
        for field in good:
            for bad in (None, 3, [], {}, True, '', 'G' * 64):
                self.refused(self.rec.signin(dict(good, **{field: bad})))
        sbody = self.h.set_contact(self.info(), CTX, 'a@b.example', 1)
        for bad in (None, 3, {}, True, '', [None], [3], [{}], [{'slot': 'x'}], [dict(sbody['sigs'][0], slot=True)],
                    [dict(sbody['sigs'][0], sig=None)], [dict(sbody['sigs'][0], hash_sig=3)]):
            self.refused(self.rec.contact(dict(sbody, sigs=bad)))
        body = self.h.set_contact(self.info(), CTX, 'a@b.example', 1)
        for bad in ('has space', '', 7, None, 'x' * 600, 'ü'):
            self.refused(self.rec.contact(dict(body, address=bad)))
        for bad in (True, -1, 1.5, '1', 2**70):
            self.refused(self.rec.contact(dict(body, sequence=bad)))

    def test_bad_context_for_recognizer(self):
        with self.assertRaises(ValueError):
            Recognizer('Bad Context')


class Replace(Base):
    def test_everyday_leak(self):
        self.signup()
        old = SoftwareHolder(SEED)                  # what the thief has: generation 0
        body = self.h.replace(self.info(), CTX, 1)  # the owner moves to generation 1
        self.assertTrue(self.rec.signin(old.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.rec.replace(body), {'ok': True})
        self.refused(self.rec.signin(old.signin(self.info(), CTX)), 'bad signature')
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.acct()['generation'], 1)
        before = copy.deepcopy(self.rec.accounts)
        self.refused(self.rec.replace(body), 'grow')   # the old replacement replayed
        self.assertEqual(self.rec.accounts, before)
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])

    def test_replace_must_grow_and_must_be_owner_signed(self):
        self.signup()
        self.h.generation = 0
        h2 = SoftwareHolder(SEED)
        self.refused(self.rec.replace(h2.replace(self.info(), CTX, 0)), 'grow')
        h2 = SoftwareHolder(SEED)
        body = h2.replace(self.info(), CTX, 5)
        for bad in (dict(body, generation=6), dict(body, everyday=flip(body['everyday'])),
                    with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig'])),
                    with_sig(body, hash_sig=None), {k: v for k, v in body.items() if k != 'sigs'}):
            self.refused(self.rec.replace(bad))
        self.assertTrue(self.rec.replace(body)['ok'])
        self.assertEqual(self.acct()['generation'], 5)
        # a leaked everyday key cannot do it: an everyday signature is not an owner signature
        thief = SoftwareHolder(SEED, generation=5)
        forged = dict(body, generation=9, everyday=xonly_pubkey(os.urandom(32)[:31] + b'\x01').hex())
        self.refused(self.rec.replace(forged))
        self.assertEqual(thief.generation, 5)


class Contact(Base):
    def test_contact_story(self):
        self.signup()
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertEqual(self.acct()['contact'], 'me@example.org')
        stale = self.h.set_contact(self.info(), CTX, 'old@example.org', 1)
        self.refused(self.rec.contact(stale), 'grow')
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'new@example.org', 5))['ok'])
        self.refused(self.rec.contact(self.h.set_contact(self.info(), CTX, 'x@example.org', 4)), 'grow')
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'none', 6))['ok'])
        self.assertIsNone(self.acct()['contact'])
        self.assertEqual(self.acct()['sequence'], 6)

    def test_tampered_contact(self):
        self.signup()
        body = self.h.set_contact(self.info(), CTX, 'me@example.org', 1)
        for bad in (dict(body, address='thief@example.org'), dict(body, sequence=2),
                    with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig']))):
            self.refused(self.rec.contact(bad))
        self.assertIsNone(self.acct()['contact'])

    def test_everyday_signed_contact_refused(self):
        self.signup()
        h = self.h
        sk = h._everyday_seckey(CTX)
        from authority.message import message_hash
        from authority.secp import schnorr_sign
        body = h.set_contact(self.info(), CTX, 'me@example.org', 1)
        everyday_sig = schnorr_sign(message_hash(CTX, P.contact_statement('thief@example.org', 2)), sk, os.urandom(32))
        thief = dict(with_sig(body, sig=everyday_sig.hex()), address='thief@example.org', sequence=2)
        self.refused(self.rec.contact(thief))
        self.assertIsNone(self.acct()['contact'])


class Chain(Base):
    def test_chain_story(self):
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 5))['ok'])
        self.assertEqual(self.acct()['chain']['position'], 5)
        used = []
        for pos in (4, 3, 2):
            body = self.h.signin_chain(self.info(), CTX)
            used.append(body)
            self.assertEqual(self.rec.signin_chain(body), {'ok': True, 'position': pos})
        self.refused(self.rec.signin_chain(used[0]), 'wrong value')          # replayed
        self.refused(self.rec.signin_chain(used[1]), 'wrong value')
        # a value at the wrong position: skip ahead, or the anchor itself
        x0 = P.chain_seed(self.h._everyday_seckey(CTX), 1)
        owner = used[0]['account']
        self.refused(self.rec.signin_chain({'account': owner, 'value': P.chain_value(x0, 0).hex()}), 'wrong value')
        self.refused(self.rec.signin_chain({'account': owner, 'value': P.chain_value(x0, 5).hex()}), 'wrong value')
        self.assertEqual(self.acct()['chain']['position'], 2)
        self.assertEqual(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), {'ok': True, 'position': 1})
        self.assertEqual(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), {'ok': True, 'position': 0})
        with self.assertRaises(HolderError):
            self.h.signin_chain(self.info(), CTX)
        self.refused(self.rec.signin_chain({'account': owner, 'value': P.chain_value(x0, 0).hex()}), 'used up')

    def test_chain_ended_by_replace_and_new_series(self):
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 4))['ok'])
        old_chain = copy.deepcopy(self.h.chains)
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        stale = self.h.signin_chain(self.info(), CTX)   # built but not yet sent
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 1))['ok'])
        self.refused(self.rec.signin_chain(stale), 'ended')
        with self.assertRaises(HolderError):
            self.h.signin_chain(self.info(), CTX)
        # the old series can't be registered again, for any generation; a new one can, for the current
        old = SoftwareHolder(SEED)
        self.refused(self.rec.chain(old.register_chain(self.info(), CTX, 1, 4)), 'current generation')
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 4)), 'series must grow')
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2, 3))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.assertEqual(old_chain[CTX]['series'], 1)
        # the old series' values are worthless now
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 3, 2))['ok'])

    def test_chain_needs_owner(self):
        self.signup()
        body = self.h.register_chain(self.info(), CTX, 1, 3)
        for bad in (dict(body, anchor=flip(body['anchor'])), dict(body, length=4), dict(body, series=2),
                    dict(body, generation=1), with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig'])), dict(body, length=0),
                    dict(body, length=P.CHAIN_LENGTH_MAX + 1)):
            self.refused(self.rec.chain(bad))
        self.assertIsNone(self.acct()['chain'])

    def test_chain_functions(self):
        x0 = P.chain_seed(b'\x01' * 32, 7)
        self.assertEqual(x0, P.tagged_hash('authority/v0/chain/seed', b'\x01' * 32 + (7).to_bytes(4, 'big')))
        x1 = P.chain_step(1, x0)
        self.assertEqual(x1, P.tagged_hash('authority/v0/chain', (1).to_bytes(4, 'big') + x0))
        self.assertEqual(P.chain_anchor(x0, 3), P.chain_step(3, P.chain_step(2, x1)))
        self.assertTrue(P.chain_accepts(P.chain_anchor(x0, 3), 3, P.chain_value(x0, 2)))
        self.assertFalse(P.chain_accepts(P.chain_anchor(x0, 3), 2, P.chain_value(x0, 2)))   # position is in the hash
        self.assertFalse(P.chain_accepts(x0, 0, x0))

    def test_statements(self):
        c = bytes(range(16))
        self.assertEqual(P.signin_statement(c), 'sign in challenge ' + c.hex())
        self.assertEqual(P.signup_statement(b'\x01' * 32, b'\x02' * 32, 3, c),
                         f'sign up keys {"01" * 32} everyday {"02" * 32} generation 3 challenge {c.hex()}')
        self.assertEqual(P.contact_statement('none', 9), 'contact none sequence 9')
        self.assertEqual(P.chain_statement(1, 2, b'\x03' * 32, 4),
                         f'chain generation 1 series 2 anchor {"03" * 32} length 4')
        with self.assertRaises(P.ProtocolError):
            P.contact_statement('a b', 1)


class Counters(Base):
    """Counters move in bounded steps, so none can be pushed to its ceiling to freeze the account
    (the reviewed attacks, turned around: the attack is refused and the owner can still act)."""

    def test_signup_generation_must_be_below_1024(self):
        self.assertEqual(P.SIGNUP_GENERATION_MAX, 1023)
        h = SoftwareHolder(SEED, 0, K.INDEX_MAX)            # the reviewed attack: sign up at 2^31 - 1
        with self.assertRaises(ValueError):
            h.signup(self.info(), CTX)                       # the holder will not sign it
        # and a recognizer refuses it even from a holder that does: build the body by hand
        body = SoftwareHolder(SEED, 0, 1023).signup(self.info(), CTX)
        for g in (1024, 2**31 - 1):
            self.refused(self.rec.signup(dict(body, generation=g)), 'bad generation')
        self.assertEqual(self.rec.accounts, {})
        self.assertTrue(self.rec.signup(body)['ok'])         # 1023 is the most
        self.assertEqual(self.acct()['generation'], 1023)

    def test_replace_steps_are_at_most_16(self):
        self.signup()
        for g in (0, 17, 100, K.INDEX_MAX):                  # not greater than stored, or too far
            owner = SoftwareHolder(SEED)
            body = (owner.replace(self.info(), CTX, g) if g <= P.GENERATION_MAX
                    else dict(owner.replace(self.info(), CTX, 1), generation=g))
            self.refused(self.rec.replace(body), 'generation must grow')
        self.assertEqual(self.acct()['generation'], 0)
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED).replace(self.info(), CTX, 16))['ok'])
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED, 0, 16).replace(self.info(), CTX, 32))['ok'])
        self.refused(self.rec.replace(SoftwareHolder(SEED, 0, 32).replace(self.info(), CTX, 49)), 'at most 16')
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED, 0, 32).replace(self.info(), CTX, 48))['ok'])
        # the holder will not ask for more than the device signs
        with self.assertRaises(HolderError):
            SoftwareHolder(SEED).replace(self.info(), CTX, 1024)

    def test_contact_sequence_steps_are_at_most_1024(self):
        self.signup()
        # the reviewed attack: jump the sequence to 2^63 - 1 so no later change is ever accepted
        for seq in (2**63 - 1, 2**31, 1025):
            body = dict(self.h.set_contact(self.info(), CTX, 'me@x', 1), sequence=seq)
            self.refused(self.rec.contact(body), 'sequence must grow by at most 1024')
        with self.assertRaises(HolderError):
            self.h.set_contact(self.info(), CTX, 'evil@x', 2**63 - 1)
        self.assertEqual(self.acct()['sequence'], 0)
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'a@x', 1024))['ok'])
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'b@x', 2048))['ok'])
        self.refused(self.rec.contact(self.h.set_contact(self.info(), CTX, 'c@x', 2048)), 'must grow')
        self.assertEqual(self.acct()['contact'], 'b@x')

    def test_chain_series_steps_are_at_most_1024(self):
        self.signup()
        for series in (2**63 - 1, 1025):
            body = dict(self.h.register_chain(self.info(), CTX, 1, 3), series=series)
            self.refused(self.rec.chain(body), 'series must grow by at most 1024')
        self.assertIsNone(self.acct()['chain'])
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1024, 3))['ok'])
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 1024, 3)), 'series must grow')
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2048, 3))['ok'])
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 3073, 3)), 'at most 1024')
        with self.assertRaises(HolderError):
            self.h.register_chain(self.info(), CTX, P.DEVICE_SEQUENCE_MAX + 1, 3)
        with self.assertRaises(ValueError):
            self.h.register_chain(self.info(), CTX, 1, P.CHAIN_LENGTH_MAX + 1)

    def test_statements_the_device_builds_are_not_free_text(self):
        for m in ('sign up keys x', 'sign in challenge x', 'contact none sequence 1', 'chain generation 1',
                  'swap slot 1 curve x', 'chain', 'contact', 'sign up', 'sign in', 'swap'):
            self.assertTrue(P.statement_start(m), m)
        for m in ('signup', 'contacts list', 'chains', 'Sign up', ' sign up', 'please sign up', 'sign upon', 'hello',
                  'swapped', 'swaps', 'Swap slot 1', 'x swap'):
            self.assertFalse(P.statement_start(m), m)


class Cutoff(Base):
    def test_cutoff(self):
        self.rec.cutoff = 5000.0
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 6))['ok'])
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.info()['cutoff'], 5000.0)
        self.clock.t = 5000.0
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'no longer')
        # owner actions and chain sign-in still work
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 1))['ok'])
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2, 3))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'no longer')
        # a new account can be created after the cutoff, by the owner's signatures
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        self.signup(other)


class Persistence(Base):
    def test_round_trip_and_public_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'store.json')
            rec = Recognizer(CTX, path, now=self.clock)
            self.rec = rec
            self.signup()
            self.assertTrue(rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertTrue(rec.chain(self.h.register_chain(self.info(), CTX, 1, 4))['ok'])
            self.assertTrue(rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
            self.assertEqual(os.listdir(d), ['store.json'])
            with open(path) as f:
                text = f.read()
            x0 = P.chain_seed(self.h._everyday_seckey(CTX), 1)
            secrets = [SEED, K.master_key(SEED)[0].to_bytes(32, 'big'), self.h._everyday_seckey(CTX),
                       K.owner_seckey(SEED, 0, CTX), self.h._everyday_branches()[0][1], self.h._everyday_branches()[0][0],
                       x0, P.chain_value(x0, 1), P.chain_value(x0, 2),   # x_3 is the current value, already used
                       self.h._hash_key(CTX).sk_seed, self.h._hash_key(CTX).sk_prf]
            for s in secrets:
                self.assertNotIn(s.hex(), text)
            for pub in (K.owner_pubkey(SEED, 0, CTX), self.h._hash_key(CTX).public, K.everyday_pubkey(SEED, 0, 0, CTX)):
                self.assertIn(pub.hex(), text)
            # reload: the same record, and the account still works
            rec2 = Recognizer(CTX, path, now=self.clock)
            self.assertEqual(rec2.accounts, rec.accounts)
            self.assertTrue(rec2.signin(self.h.signin(rec2.info(), CTX))['ok'])
            self.assertEqual(rec2.signin_chain(self.h.signin_chain(rec2.info(), CTX)), {'ok': True, 'position': 2})
            self.assertTrue(Recognizer(CTX, path, now=self.clock).accounts[next(iter(rec.accounts))]['chain']['position'] == 2)
            self.refused(rec2.signup(self.h.signup(rec2.info(), CTX)), 'exists')
            with self.assertRaises(ValueError):
                Recognizer('other.example', path)


class Http(unittest.TestCase):
    def setUp(self):
        self.rec = Recognizer(CTX)
        self.srv = make_server(self.rec, 0)
        self.assertEqual(self.srv.server_address[0], '127.0.0.1')
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.client = Client(f'http://127.0.0.1:{self.srv.server_address[1]}')
        self.h = SoftwareHolder(SEED)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_round_trip(self):
        c, h = self.client, self.h
        info = c.info()
        self.assertEqual(info['context'], CTX)
        self.assertIsNone(info['cutoff'])
        r = c.post('signup', h.signup(c.info(), CTX))
        self.assertEqual(r, {'ok': True, 'account': h._account_id(CTX)})
        self.assertFalse(c.post('signup', h.signup(c.info(), CTX))['ok'])
        self.assertEqual(c.post('signin', h.signin(c.info(), CTX)), {'ok': True})
        self.assertEqual(c.post('contact', h.set_contact(c.info(), CTX, 'me@example.org', 1)), {'ok': True})
        self.assertEqual(c.post('chain', h.register_chain(c.info(), CTX, 1, 3)), {'ok': True})
        self.assertEqual(c.post('signin-chain', h.signin_chain(c.info(), CTX)), {'ok': True, 'position': 2})
        old = SoftwareHolder(SEED)
        self.assertEqual(c.post('replace', h.replace(c.info(), CTX, 1)), {'ok': True})
        r = c.post('signin', old.signin(c.info(), CTX))
        self.assertFalse(r['ok'])
        self.assertEqual(c.post('signin', h.signin(c.info(), CTX)), {'ok': True})
        self.assertFalse(c.post('signin-chain', {'account': h._account_id(CTX), 'value': '00' * 32})['ok'])
        self.assertFalse(c.post('nope', {})['ok'])

    def test_find_over_http(self):
        c, h = self.client, self.h
        self.assertTrue(c.post('signup', h.signup(c.info(), CTX))['ok'])
        key = h._slot_keys(CTX, 1)[0].hex()
        r = c.post('find', {'curve': key})
        self.assertEqual([a['account'] for a in r['accounts']], [h._account_id(CTX)])
        self.assertEqual(c.post('find', {'curve': '00' * 32}), {'ok': True, 'accounts': []})
        self.assertFalse(c.post('find', {'curve': 'zz'})['ok'])
        self.assertFalse(c.post('find', {})['ok'])
        new = SoftwareHolder(SEED)
        self.assertEqual(new.adopt(c.info(), CTX, r['accounts'])['account'], h._account_id(CTX))
        self.assertTrue(c.post('contact', new.set_contact(c.info(), CTX, 'me@example.org', 1))['ok'])

    def test_bad_requests(self):
        import urllib.request, urllib.error
        base = self.client.url
        for req in (urllib.request.Request(base + 'signup', b'not json'),
                    urllib.request.Request(base + 'signup', b'[1]'),
                    urllib.request.Request(base + 'elsewhere', b'{}'),
                    urllib.request.Request(base + 'info', b'{}')):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req)
            self.assertIn(cm.exception.code, (400, 404))
            cm.exception.close()
        self.assertEqual(self.client.info()['context'], CTX)


@unittest.skipUnless(os.environ.get('DEVICE'), 'set DEVICE to run against a device')
class DeviceStory(unittest.TestCase):
    def test_device_holder(self):
        from tests.test_device import connect
        dev = connect()
        try:
            dev.debug_set_mnemonic(MNEMONIC)
            rec = Recognizer(CTX)
            h = DeviceHolder(dev, 0, dev.get_everyday(0))
            self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
            acct = rec.accounts[h._account_id(CTX)]
            self.assertEqual(acct['keys'], [{'curve': K.owner_pubkey(SEED, 0, CTX).hex(),
                                             'hash': K.owner_hash_key(SEED, 0, CTX).public.hex()}])
            self.assertEqual(acct['everyday'], K.everyday_pubkey(SEED, 0, 0, CTX).hex())
            self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 3))['ok'])
            self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
            old = SoftwareHolder(SEED)
            self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
            self.assertEqual(rec.accounts[h._account_id(CTX)]['everyday'],
                             K.everyday_pubkey(SEED, 0, 1, CTX).hex())
            self.assertFalse(rec.signin(old.signin(rec.info(), CTX))['ok'])
            self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
            with self.assertRaises(HolderError):
                h.signup({'context': 'evil.example', 'challenge': '00' * 16}, CTX)
        finally:
            dev.close()


class Mnemonic(unittest.TestCase):
    def test_words(self):
        self.assertEqual(len(K.wordlist()), 2048)
        for n in (12, 15, 18, 21, 24):
            m = K.new_mnemonic(n)
            self.assertEqual(len(m.split()), n)
            self.assertTrue(K.mnemonic_valid(m))
        self.assertTrue(K.mnemonic_valid(MNEMONIC))
        self.assertTrue(K.mnemonic_valid('legal winner thank year wave sausage worth useful legal winner thank yellow'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 12))
        self.assertFalse(K.mnemonic_valid('abandon ' * 11 + 'zebra'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 11 + 'notaword'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 10 + 'about'))
        self.assertNotEqual(K.new_mnemonic(), K.new_mnemonic())
        with self.assertRaises(ValueError):
            K.new_mnemonic(13)


if __name__ == '__main__':
    unittest.main()
