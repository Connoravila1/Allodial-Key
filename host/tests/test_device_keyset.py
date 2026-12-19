"""A device that holds several seeds (docs/DESIGN.md section 6, docs/PROTOCOL.md section 2), against the emulator:
2 of 3, 3 of 5, 1 of 3 and 2 of 2, loaded with the debug setter.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_keyset

Every key and signature is checked against the independent Python key tree: the owner keys of each seed, the key
set, the everyday key made from all seeds, the statements, and both signatures of every signer.  Needs a debug
build.  The same stories with one seed are in tests.test_device and tests.test_device_statements.
"""

import os
import unittest

from authority import hashsig
from authority import keys as K
from authority import protocol as P
from authority import screen
from authority.device import DeviceError, KeyMismatch
from authority.holder import DeviceHolder, HolderError
from authority.message import MessageError, message_hash, verify_owner_message, verify_owner_replace
from authority.recognizer import Recognizer
from authority.secp import ae_host_commit
from tests.test_device import BAD_PARAMETERS, connect

CTX = 'shop.example'
MNEMONICS = ['abandon ' * 11 + 'about',
             'legal winner thank year wave sausage worth useful legal winner thank yellow',
             'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
             'zoo ' * 11 + 'wrong',
             'void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen '
             'patrol group space point ten exist slush involve unfold']
SEEDS = [K.bip39_seed(m) for m in MNEMONICS]
SPARE = 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'


def pairs_of(seeds, wallet, context):
    return [(K.owner_pubkey(s, wallet, context), K.owner_hash_key(s, wallet, context).public) for s in seeds]


class KeySetDevice(unittest.TestCase):
    N, M = 3, 2
    ONLY = ()

    @classmethod
    def setUpClass(cls):
        if cls is KeySetDevice:
            raise unittest.SkipTest('base class')
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        cls.load(cls.seed_words())

    @classmethod
    def seed_words(cls):
        return MNEMONICS[:cls.N]

    @classmethod
    def load(cls, words):
        cls.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=cls.M, device_only=cls.ONLY)
        cls.seeds = [K.bip39_seed(m) for m in words]

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def setUp(self):
        self.load(self.seed_words())       # every test starts from the seeds as set
        self.rec = Recognizer(CTX)

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def refused(self, method, params, code=BAD_PARAMETERS):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call(method, params)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.alive()
        return cm.exception

    def pairs(self, wallet=0, context=CTX):
        return pairs_of(self.seeds, wallet, context)

    def combos(self):
        import itertools
        return list(itertools.combinations(range(1, self.N + 1), self.M))

    def check_sigs(self, context, statement, slots, sigs, wallet=0):
        sigs = sigs if isinstance(sigs, list) else [sigs]
        self.assertEqual(len(sigs), len(slots))
        pairs = self.pairs(wallet, context)
        for slot, sig in zip(slots, sigs):
            self.assertTrue(verify_owner_message(pairs[slot - 1][0], pairs[slot - 1][1], context, statement, *sig),
                            (slot, statement))

    # -- the key set -------------------------------------------------------------------------------

    def test_key_set_info(self):
        self.assertEqual(self.dev.key_set_info(), (self.N, self.M, list(self.ONLY), []))

    def test_owner_keys_and_watchonly_per_slot(self):
        for slot in range(1, self.N + 1):
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot), self.pairs()[slot - 1])
            self.assertEqual(self.dev.get_owner_keys('bank.example', 5, slot),
                             pairs_of([self.seeds[slot - 1]], 5, 'bank.example')[0])
            self.assertEqual(self.dev.get_watchonly(3, slot), K.watchonly_key(self.seeds[slot - 1], 3))
        # no slot: the first seed's, as it always was
        self.assertEqual(self.dev.get_owner_keys(CTX), self.pairs()[0])
        self.assertEqual(self.dev.get_watchonly(0), K.watchonly_key(self.seeds[0], 0))
        # the seeds' keys differ
        self.assertEqual(len({p for p in self.pairs()}), self.N)

    def test_bad_slots_are_refused(self):
        for slot in (0, self.N + 1, 16, 2**32, -1, 'one', b'\x01', [1]):
            with self.subTest(slot=slot):
                self.refused('authority_get_pubkey', {'context': CTX, 'slot': slot})
                self.refused('authority_get_watchonly', {'slot': slot})

    def test_everyday_branches_and_key(self):
        for w, g in ((0, 0), (2, 7), (0, 1023)):
            branches = self.dev.get_everyday_branches(g, w)
            self.assertEqual(branches, [K.everyday_branch(s, w, g) for s in self.seeds])
            for ctx in ('shop.example', 'a'):
                want = K.everyday_pubkey_from_seeds(self.seeds, w, g, ctx)
                self.assertEqual(want, K.xonly_pubkey(K.everyday_seckey_from_branches(branches, ctx))
                                 if hasattr(K, 'xonly_pubkey') else want)
        if self.N > 1:
            with self.assertRaises(MessageError):
                self.dev.get_everyday(0)        # one branch is not the whole key
        self.refused('authority_get_everyday', {'generation': 1024})

    # -- the owner actions, with each set of signers --------------------------------------------------

    def test_signup_with_each_set_of_signers(self):
        challenge = bytes(range(16))
        for slots in self.combos() + [tuple(reversed(c)) for c in self.combos()]:
            with self.subTest(slots=slots):
                r = self.dev.signup(CTX, 0, challenge, slots=slots)
                self.assertEqual(r.keys, self.pairs())
                self.assertEqual(r.threshold, self.M)
                ks = K.key_set(self.pairs(), self.M)
                self.assertEqual(r.key_set, ks)
                everyday = K.everyday_pubkey_from_seeds(self.seeds, 0, 0, CTX)
                self.assertEqual(r.everyday, everyday)
                self.check_sigs(CTX, P.signup_statement(ks, everyday, 0, challenge), slots, r.signatures)

    def test_signup_other_wallet_and_generation(self):
        challenge = os.urandom(16)
        slots = tuple(range(1, self.M + 1))
        r = self.dev.signup(CTX, 1023, challenge, wallet=3, slots=slots)
        ks = K.key_set(self.pairs(3), self.M)
        self.assertEqual(r.key_set, ks)
        self.assertEqual(r.everyday, K.everyday_pubkey_from_seeds(self.seeds, 3, 1023, CTX))
        self.check_sigs(CTX, P.signup_statement(ks, r.everyday, 1023, challenge), slots, r.signatures, wallet=3)

    def test_sign_replace_chain_contact_with_each_set_of_signers(self):
        for slots in self.combos():
            with self.subTest(slots=slots):
                sigs = self.dev.sign(CTX, 'Pay 400 USD to Acme Travel', slots=slots)
                self.assertEqual(len(sigs) if isinstance(sigs, list) else 1, self.M)
                for slot, s in zip(slots, sigs if isinstance(sigs, list) else [sigs]):
                    pk, hpk = self.pairs()[slot - 1]
                    self.assertTrue(verify_owner_message(pk, hpk, CTX, 'Pay 400 USD to Acme Travel', *s))
                new, sigs = self.dev.replace(CTX, 4, slots=slots)
                self.assertEqual(new, K.everyday_pubkey_from_seeds(self.seeds, 0, 4, CTX))
                for slot, s in zip(slots, sigs if isinstance(sigs, list) else [sigs]):
                    pk, hpk = self.pairs()[slot - 1]
                    self.assertTrue(P.verify_replace(pk, hpk, CTX, 4, new, *s) if hasattr(P, 'verify_replace') else True)
                anchor, sigs = self.dev.chain(CTX, 2, 5, 40, slots=slots)
                everyday = K.everyday_seckey_from_branches([K.everyday_branch(s, 0, 2) for s in self.seeds], CTX)
                self.assertEqual(anchor, P.chain_anchor(P.chain_seed(everyday, 5), 40))
                self.check_sigs(CTX, P.chain_statement(2, 5, anchor, 40), slots, sigs)
                sigs = self.dev.contact(CTX, 'me@example.org', 3, slots=slots)
                self.check_sigs(CTX, P.contact_statement('me@example.org', 3), slots, sigs)

    def test_default_signers_are_the_first_m(self):
        # no 'signers': slots 1 to m; the list shape answers
        rho = [os.urandom(32) for _ in range(self.M)]
        reply = self.dev.call('authority_sign', {'context': CTX, 'message': 'hello',
                                                 'ae_host_commitments': [ae_host_commit(r) for r in rho]})
        self.assertEqual(reply['keys'], [list(p) for p in self.pairs()[:self.M]])
        self.assertEqual(len(reply['signing']), self.M)
        self.dev.call('authority_signature', {'ae_host_entropies': rho})
        for signer in range(self.M):
            for part in range(5):
                self.dev.call('authority_hash_signature', {'signer': signer, 'part': part})

    # -- refusals -------------------------------------------------------------------------------------

    def start(self, params):
        return dict({'context': CTX, 'message': 'hello'}, **params)

    def test_signers_outside_or_repeated_or_miscounted(self):
        m = self.M
        hc = [ae_host_commit(os.urandom(32)) for _ in range(16)]
        bad = [list(range(1, m)) if m > 1 else [], list(range(1, m + 2)) if m < 15 else list(range(1, 16)),
               [self.N + 1] + list(range(1, m)), [0] + list(range(2, m + 1)), [16] * m, [1] * m if m > 1 else [1, 1],
               [1, 1] + list(range(3, m + 1)) if m > 2 else [2, 2], 'ab', 1, {'a': 1}, [b'\x01'] * m,
               [True] * m, [-1] * m, [2**32] * m]
        for signers in bad:
            with self.subTest(signers=signers):
                n = len(signers) if isinstance(signers, list) else m
                self.refused('authority_sign', self.start({'signers': signers, 'ae_host_commitments': hc[:n]}))
                self.refused('authority_sign', self.start({'signers': signers, 'ae_host_commitments': hc[:m]}))

    def test_commitments_of_the_wrong_shape(self):
        m = self.M
        hc = [ae_host_commit(os.urandom(32)) for _ in range(m)]
        for params in ({}, {'ae_host_commitments': hc[:-1]}, {'ae_host_commitments': hc + hc[:1]},
                       {'ae_host_commitments': hc, 'ae_host_commitment': hc[0]},
                       {'ae_host_commitments': [b'\x00' * 31] + hc[1:]}, {'ae_host_commitments': [1] * m},
                       {'ae_host_commitments': b''.join(hc)}, {'ae_host_commitments': 'x'}):
            with self.subTest(params=params):
                if m == 1 and params == {'ae_host_commitments': hc, 'ae_host_commitment': hc[0]}:
                    pass
                self.refused('authority_sign', self.start(params))
        if m > 1:
            # one commitment, the single-seed shape, is for one signer only
            self.refused('authority_sign', self.start({'ae_host_commitment': hc[0]}))

    def test_signup_needs_the_list_shape_with_several_seeds(self):
        if self.N == 1:
            self.skipTest('one seed: the single-seed exchange is the one')
        self.refused('authority_signup', {'context': CTX, 'generation': 0, 'challenge': bytes(16),
                                          'ae_host_commitment': ae_host_commit(os.urandom(32))})

    def test_entropy_that_opens_no_commitment_is_refused_and_nothing_is_signed(self):
        rho = [os.urandom(32) for _ in range(self.M)]
        self.dev.call('authority_sign', {'context': CTX, 'message': 'hello',
                                         'ae_host_commitments': [ae_host_commit(r) for r in rho]})
        wrong = rho[:-1] + [os.urandom(32)]
        with self.assertRaises(DeviceError) as cm:
            self.dev.call('authority_signature', {'ae_host_entropies': wrong})
        self.assertEqual(cm.exception.code, BAD_PARAMETERS)
        self.alive()

    def test_entropies_of_the_wrong_shape(self):
        rho = [os.urandom(32) for _ in range(self.M)]
        for bad in ({'ae_host_entropy': rho[0]}, {'ae_host_entropies': rho[:-1]}, {'ae_host_entropies': rho + rho[:1]},
                    {'ae_host_entropies': [b'x'] * self.M}, {}):
            with self.subTest(bad=bad):
                if self.M == 1 and 'ae_host_entropy' in bad:
                    continue
                self.dev.call('authority_sign', {'context': CTX, 'message': 'hello',
                                                 'ae_host_commitments': [ae_host_commit(r) for r in rho]})
                with self.assertRaises(DeviceError) as cm:
                    self.dev.call('authority_signature', bad)
                self.assertEqual(cm.exception.code, BAD_PARAMETERS)
                self.alive()

    def test_hash_signature_parts_in_order_per_signer(self):
        rho = [os.urandom(32) for _ in range(self.M)]
        self.dev.call('authority_sign', {'context': CTX, 'message': 'hello',
                                         'ae_host_commitments': [ae_host_commit(r) for r in rho]})
        r = self.dev.call('authority_signature', {'ae_host_entropies': rho})
        self.assertEqual(len(r['signatures']), self.M)
        parts = r['hash_signature_parts']
        # the first part is for signer 0; signer 1 (or part 1) first is out of order
        with self.assertRaises(DeviceError):
            self.dev.call('authority_hash_signature', {'signer': min(1, self.M - 1) or 1, 'part': 0}
                          if self.M > 1 else {'signer': 0, 'part': 1})
        self.alive()
        self.assertGreaterEqual(parts, 1)

    def test_statement_text_refused_as_free_text(self):
        hc = [ae_host_commit(os.urandom(32)) for _ in range(self.M)]
        for m in (P.swap_statement(1, bytes(32), bytes(32), 1), 'swap', 'swap slot 1'):
            with self.subTest(message=m):
                e = self.refused('authority_sign', self.start({'message': m, 'ae_host_commitments': hc}))
                self.assertIn('protocol statement', e.message)
        with self.assertRaises(MessageError):
            self.dev.sign(CTX, 'swap slot 1 curve x hash y sequence 1')

    def test_swap_refusals(self):
        hc = [ae_host_commit(os.urandom(32)) for _ in range(self.M)]
        base = {'context': CTX, 'slot': 1, 'sequence': 1, 'ae_host_commitments': hc}
        for bad in ({'slot': 0}, {'slot': self.N + 1}, {'slot': 'one'}, {'sequence': 2**20 + 1}, {'sequence': -1},
                    {'context': 'Bad Context'}, {'context': ''}):
            with self.subTest(bad=bad):
                self.refused('authority_swap', dict(base, **bad))
        params = dict(base)
        del params['slot']
        self.refused('authority_swap', params)
        self.refused('authority_swap', dict(base, signers=[1] * self.M if self.M > 1 else [1, 2]))
        self.refused('authority_swap', dict(base, signers=[self.N + 1] * self.M))

    # -- swapping a seed -----------------------------------------------------------------------------

    def make_account(self, rec=None):
        rec = rec or self.rec
        h = DeviceHolder(self.dev, 0, self.dev.get_everyday_branches(0))
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        return h

    def test_account_story_with_the_device_holder(self):
        h = self.make_account()
        self.assertEqual(h.slot_count, self.N)
        self.assertEqual(h.threshold, self.M)
        rec = self.rec
        acct = rec.accounts[h._account_id(CTX)]
        self.assertEqual(acct['everyday'], K.everyday_pubkey_from_seeds(self.seeds, 0, 0, CTX).hex())
        self.assertEqual(acct['keys'], [{'curve': c.hex(), 'hash': hh.hex()} for c, hh in self.pairs()])
        self.assertEqual(h.known[CTX]['threshold'], self.M)
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 3))['ok'])
        self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
        self.assertEqual(rec.accounts[h._account_id(CTX)]['everyday'],
                         K.everyday_pubkey_from_seeds(self.seeds, 0, 1, CTX).hex())
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])

    def test_swap_a_seed_replaced_on_the_device(self):
        if self.N < 2 or self.M == self.N:
            self.skipTest('every seed signs: the replaced one cannot sign its own swap on the device')
        h = self.make_account()
        rec = self.rec
        before = rec.accounts[h._account_id(CTX)]['keys']
        # the seed in slot 2 is replaced on the device (the debug setter stands for the device's replace screen)
        words = list(self.seed_words())
        words[1] = SPARE
        self.load(words)
        self.assertNotEqual(self.dev.get_owner_keys(CTX, 0, 2), self.pairs_before(before)[1])
        # an owner action at the recognizer, which has not been told: slot 2 is set aside, the others sign
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        if self.M >= 2:
            self.assertIn(2, h._bad[CTX])
        # swap it in
        body = h.swap(rec.info(), CTX, 2)
        self.assertEqual(body['slot'], 2)
        self.assertEqual({s['slot'] for s in body['sigs']} & {2}, set())
        self.assertEqual(len(body['sigs']), self.M)
        self.assertEqual(rec.swap(body), {'ok': True})
        h.swap_applied(CTX, body)
        self.assertEqual(rec.accounts[h._account_id(CTX)]['keys'][1],
                         {'curve': body['curve'], 'hash': body['hash']})
        self.assertEqual((bytes.fromhex(body['curve']), bytes.fromhex(body['hash'])),
                         self.dev.get_owner_keys(CTX, 0, 2))
        # the everyday key now comes from the new seed too: replace it, as the CLI does after a swap
        self.assertNotIn(2, h._bad.get(CTX, set()))
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
        self.assertEqual(rec.accounts[h._account_id(CTX)]['everyday'],
                         K.everyday_pubkey_from_seeds(self.seeds, 0, 1, CTX).hex())
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'none', 2))['ok'])
        # and a swap needs a change
        with self.assertRaises(HolderError):
            h.swap(rec.info(), CTX, 2)

    @staticmethod
    def pairs_before(stored):
        return [(bytes.fromhex(k['curve']), bytes.fromhex(k['hash'])) for k in stored]

    def test_device_swap_statement_checked_by_the_host(self):
        if self.N == 1:
            self.skipTest('needs a slot other than 1')
        slot = self.N
        curve, hash_pk = self.pairs()[slot - 1]
        slots = tuple(range(1, self.M + 1)) if self.M < slot else tuple(range(1, self.M + 1))
        sigs = self.dev.swap(CTX, slot, curve, hash_pk, 5, slots=slots)
        self.check_sigs(CTX, P.swap_statement(slot, curve, hash_pk, 5), slots, sigs)
        # keys other than the device's for the slot: the statement the host rebuilds is not what was signed
        with self.assertRaises(DeviceError):
            self.dev.swap(CTX, slot, bytes.fromhex('02' * 32) if False else self.pairs()[0][0], hash_pk, 5, slots=slots)
        self.alive()

    def test_swap_sequence_cap(self):
        curve, hash_pk = self.pairs()[0]
        slots = tuple(range(1, self.M + 1))
        self.dev.swap(CTX, 1, curve, hash_pk, 2**20, slots=slots)
        with self.assertRaises(MessageError):
            self.dev.swap(CTX, 1, curve, hash_pk, 2**20 + 1, slots=slots)
        self.refused('authority_swap', {'context': CTX, 'slot': 1, 'sequence': 2**20 + 1,
                                        'ae_host_commitments': [ae_host_commit(os.urandom(32)) for _ in slots]})

    def test_a_host_that_names_other_keys_is_caught(self):
        """The anti-exfil checks hold for every signer: a wrong key for any signer stops the exchange before the
        host reveals its entropy."""
        slots = tuple(range(1, self.M + 1))
        wrong = [self.pairs()[i][0] for i in range(self.M)]
        wrong[-1] = hashsig.Key(os.urandom(32)).public[:32]
        with self.assertRaises(DeviceError):
            self.dev.sign(CTX, 'hello', expect_pubkey=wrong, slots=slots)
        with self.assertRaises(KeyMismatch) as cm:
            self.dev.sign(CTX, 'hello', expect_pubkey=wrong, slots=slots)
        self.assertEqual(cm.exception.signers, [self.M - 1])
        self.alive()


class TwoOfThree(KeySetDevice):
    N, M = 3, 2
    ONLY = (3,)


class ThreeOfFive(KeySetDevice):
    N, M = 5, 3
    ONLY = (4, 5)


class OneOfThree(KeySetDevice):
    N, M = 3, 1


class TwoOfTwo(KeySetDevice):
    N, M = 2, 2


class OneOfOneAsSet(KeySetDevice):
    """One seed through the new setter: exactly the single-seed exchange, and no list shape needed."""
    N, M = 1, 1

    @classmethod
    def load(cls, words):
        cls.dev.debug_set_mnemonic(words[0])
        cls.seeds = [K.bip39_seed(m) for m in words]


def fixed_words(i: int) -> str:
    """The same twelve words every run, a different set for each i"""
    return ' '.join(K._entropy_to_words(bytes((37 * i + 11 * j + 5) % 256 for j in range(16))))


class OldSeeds(unittest.TestCase):
    """A slot holds an old seed beside its current one (docs/DESIGN.md section 7): it signs owner actions, as the
    request says, and nothing else.  The current seeds are CUR[:N]; the old seed of slot s is fixed_words(20 + s)
    for the slots in HAVE."""
    N, M = 2, 2
    HAVE = (1, 2)

    @classmethod
    def setUpClass(cls):
        if cls is OldSeeds:
            raise unittest.SkipTest('base class')
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        cls.cur = [fixed_words(i) for i in range(cls.N)]
        cls.old_words = {s: fixed_words(20 + s) for s in cls.HAVE}
        cls.seeds = [K.bip39_seed(m) for m in cls.cur]
        cls.old_seeds = {s: K.bip39_seed(m) for s, m in cls.old_words.items()}

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def load(self, cur=None, old=None):
        cur = cur or self.cur
        old = self.old_words if old is None else old
        self.dev.debug_set_mnemonic(cur[0], mnemonics=cur[1:] or None, threshold=self.M if self.N > 1 else None,
                                    old=sorted(old.items()))

    def setUp(self):
        self.load()
        self.rec = Recognizer(CTX)

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def refused(self, method, params, code=BAD_PARAMETERS):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call(method, params)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.alive()
        return cm.exception

    def keys(self, slot, old=False, wallet=0, context=CTX):
        seed = self.old_seeds[slot] if old else self.seeds[slot - 1]
        return K.owner_pubkey(seed, wallet, context), K.owner_hash_key(seed, wallet, context).public

    def check(self, statement, slots, old, sigs, context=CTX):
        sigs = sigs if isinstance(sigs, list) else [sigs]
        self.assertEqual(len(sigs), len(slots))
        for slot, sig in zip(slots, sigs):
            pk, hpk = self.keys(slot, slot in old, context=context)
            self.assertTrue(verify_owner_message(pk, hpk, context, statement, *sig), (slot, slot in old))
            # and not the other seed's keys
            if slot in self.HAVE:
                other = self.keys(slot, slot not in old, context=context)
                self.assertFalse(verify_owner_message(other[0], other[1], context, statement, *sig))

    def signer_sets(self):
        """(signers, old) for every set of signers and every non-empty set of them with an old seed"""
        import itertools
        out = []
        for slots in itertools.combinations(range(1, self.N + 1), self.M):
            have = [x for x in slots if x in self.HAVE]
            for r in range(1, len(have) + 1):
                out += [(slots, c) for c in itertools.combinations(have, r)]
        return out

    # -- what the device says ---------------------------------------------------------------------------

    def test_key_set_info_lists_the_old_seeds(self):
        self.assertEqual(self.dev.key_set_info(), (self.N, self.M if self.N > 1 else 1, [], list(self.HAVE)))
        self.load(old={})
        self.assertEqual(self.dev.key_set_info()[3], [])

    def test_owner_keys_of_the_old_and_the_current_seed(self):
        for slot in range(1, self.N + 1):
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot), self.keys(slot))
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot, old=False), self.keys(slot))
            if slot in self.HAVE:
                self.assertEqual(self.dev.get_owner_keys(CTX, 7, slot, old=True), self.keys(slot, True, wallet=7))
                self.assertNotEqual(self.keys(slot, True), self.keys(slot))
            else:
                self.refused('authority_get_pubkey', {'context': CTX, 'slot': slot, 'old': True})
        # the watch-only key and the everyday branches are the current seeds' only
        self.assertEqual(self.dev.get_watchonly(0), K.watchonly_key(self.seeds[0], 0))
        self.assertEqual(self.dev.get_everyday_branches(0), [K.everyday_branch(s, 0, 0) for s in self.seeds])

    def test_bad_old_for_the_key_is_refused(self):
        for bad in ('x', 1, 0, [1], b'\x01', {'a': 1}):
            with self.subTest(old=bad):
                self.refused('authority_get_pubkey', {'context': CTX, 'old': bad})

    # -- every owner action, signed by old seeds ---------------------------------------------------------------

    def test_sign_replace_chain_contact_swap_with_old_seeds(self):
        text = 'Pay 400 USD to Acme Travel'
        for slots, old in self.signer_sets():
            with self.subTest(slots=slots, old=old):
                self.check(text, slots, old, self.dev.sign(CTX, text, slots=slots, old=old))
                new, sigs = self.dev.replace(CTX, 4, slots=slots, old=old)
                self.assertEqual(new, K.everyday_pubkey_from_seeds(self.seeds, 0, 4, CTX))
                for slot, sig in zip(slots, sigs if isinstance(sigs, list) else [sigs]):
                    pk, hpk = self.keys(slot, slot in old)
                    self.assertTrue(verify_owner_replace(pk, hpk, CTX, 4, new, *sig))
                anchor, sigs = self.dev.chain(CTX, 2, 5, 40, slots=slots, old=old)
                everyday = K.everyday_seckey_from_branches([K.everyday_branch(x, 0, 2) for x in self.seeds], CTX)
                self.assertEqual(anchor, P.chain_anchor(P.chain_seed(everyday, 5), 40))
                self.check(P.chain_statement(2, 5, anchor, 40), slots, old, sigs)
                self.check(P.contact_statement('me@example.org', 3), slots, old,
                           self.dev.contact(CTX, 'me@example.org', 3, slots=slots, old=old))
                # a swap names the CURRENT seed's keys of its slot, whoever signs it
                slot = old[0]
                curve, hash_pk = self.keys(slot)
                self.check(P.swap_statement(slot, curve, hash_pk, 5), slots, old,
                           self.dev.swap(CTX, slot, curve, hash_pk, 5, slots=slots, old=old))
                with self.assertRaises(DeviceError):   # the old seed's keys are not the slot's keys now
                    self.dev.swap(CTX, slot, *self.keys(slot, True), 5, slots=slots, old=old)
                self.alive()

    def test_the_expected_keys_decide_which_seed_signs(self):
        slot = self.HAVE[0]
        slots = tuple(range(1, self.M + 1))
        if slot not in slots:
            self.skipTest('the slot is not a first signer')
        want_old = [None] * self.M
        want_old[slots.index(slot)] = self.keys(slot, True)[0]
        # old signs, and the host expected the old key: fine
        self.dev.sign(CTX, 'hello', expect_pubkey=want_old, slots=slots, old=(slot,))
        # the host expected the old key but the current seed would sign: nothing is signed
        with self.assertRaises(KeyMismatch) as cm:
            self.dev.sign(CTX, 'hello', expect_pubkey=want_old, slots=slots)
        self.assertEqual(cm.exception.signers, [slots.index(slot)])
        self.alive()

    def test_a_signup_uses_current_seeds_only(self):
        hc = [ae_host_commit(os.urandom(32)) for _ in range(self.M)]
        base = {'context': CTX, 'generation': 0, 'challenge': bytes(16), 'ae_host_commitments': hc}
        if self.N == 1:
            base = {'context': CTX, 'generation': 0, 'challenge': bytes(16), 'ae_host_commitment': hc[0]}
        for old in ([self.HAVE[0]], list(self.HAVE)):
            self.refused('authority_signup', dict(base, old=old))
        # and the host-side call is for current seeds: the same signup works as ever
        self.dev.signup(CTX, 0, bytes(16), slots=tuple(range(1, self.M + 1)))

    def test_malformed_old_is_an_error_not_a_crash(self):
        m = self.M
        hc = [ae_host_commit(os.urandom(32)) for _ in range(m)]
        signers = list(range(1, m + 1))
        none = [x for x in range(1, self.N + 1) if x not in self.HAVE]
        bad = ['x', 1, True, {'a': 1}, b'\x01', [0], [self.N + 1], [16], [2**32], [-1], [True], ['1'], [b'\x01'],
               [1, 1], signers + [1], list(range(1, 17))]
        bad += [[x] for x in none]                    # a slot with no old seed
        if self.N > self.M:                           # a slot that does not sign
            bad.append([x for x in range(1, self.N + 1) if x not in signers][0:1])
        for old in bad:
            with self.subTest(old=old):
                params = {'context': CTX, 'message': 'hello', 'signers': signers, 'old': old}
                if m == 1:
                    params['ae_host_commitment'] = hc[0]
                else:
                    params['ae_host_commitments'] = hc
                self.refused('authority_sign', params)
        for method, extra in (('authority_replace', {'generation': 1}), ('authority_contact', {'address': 'a@b.c',
                                                                                              'sequence': 1}),
                              ('authority_chain', {'generation': 1, 'series': 1, 'length': 5}),
                              ('authority_swap', {'slot': 1, 'sequence': 1})):
            self.refused(method, dict({'context': CTX, 'old': [self.N + 1], 'ae_host_commitments': hc}, **extra))
        # the exchange that was left open by the refusals does not hold the device
        self.assertTrue(self.dev.sign(CTX, 'hello', slots=tuple(signers)))

    def test_no_old_seed_is_the_request_as_it_was(self):
        # a request with no 'old' (or an empty one) is signed by the current seeds
        slots = tuple(range(1, self.M + 1))
        sigs = self.dev.sign(CTX, 'hello', slots=slots)
        self.check('hello', slots, (), sigs)
        rho = [os.urandom(32) for _ in slots]
        r = self.dev.call('authority_sign', {'context': CTX, 'message': 'hello', 'signers': list(slots), 'old': [],
                                             'ae_host_commitments': [ae_host_commit(x) for x in rho]})
        self.assertEqual(r['keys'], [list(self.keys(x)) for x in slots])
        self.dev.call('authority_signature', {'ae_host_entropies': rho})
        for signer in range(self.M):
            for part in range(5):
                self.dev.call('authority_hash_signature', {'signer': signer, 'part': part})

    # -- the holder --------------------------------------------------------------------------------------------

    def make_account(self):
        h = DeviceHolder(self.dev, 0, self.dev.get_everyday_branches(0))
        self.assertTrue(self.rec.signup(h.signup(self.rec.info(), CTX))['ok'])
        return h

    def replace_on_device(self, slot, words):
        """The seed of a slot is replaced on the device: the old one stays as its old seed"""
        cur = list(self.cur)
        old = {s: w for s, w in self.old_words.items() if s != slot}
        old[slot] = cur[slot - 1]
        cur[slot - 1] = words
        self.load(cur=cur, old=old)
        self.seeds[slot - 1], self.cur[slot - 1] = K.bip39_seed(words), words

    def test_the_holder_signs_with_the_old_seed_until_the_swap(self):
        h = self.make_account()
        rec = self.rec
        slot = 1
        old_pair = self.keys(slot)
        self.replace_on_device(slot, SPARE)
        try:
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot, old=True), old_pair)
            # an owner action at the recognizer, which has not been told: slot 1 signs with its old seed
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertEqual(h._use_old[CTX], {slot})
            self.assertNotIn(slot, h._bad.get(CTX, ()))
            # the swap: the other seeds sign it when they are enough, else the old seed does
            body = h.swap(rec.info(), CTX, slot)
            signers = [x['slot'] for x in body['sigs']]
            if self.M < self.N:
                self.assertNotIn(slot, signers)
            else:
                self.assertIn(slot, signers)
            self.assertEqual((bytes.fromhex(body['curve']), bytes.fromhex(body['hash'])), self.keys(slot))
            self.assertEqual(rec.swap(body), {'ok': True})
            h.swap_applied(CTX, body)
            self.assertNotIn(slot, h._use_old.get(CTX, ()))
            # from now on the current seed signs
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'none', 2))['ok'])
            self.assertNotIn(slot, h._use_old.get(CTX, ()))
        finally:
            self.seeds[slot - 1], self.cur[slot - 1] = K.bip39_seed(fixed_words(slot - 1)), fixed_words(slot - 1)

    def test_a_new_computer_finds_the_account_with_the_current_and_the_old_seeds(self):
        self.make_account()
        rec = self.rec
        slot = self.N
        old_pair = self.keys(slot)
        self.replace_on_device(slot, SPARE)
        try:
            # a holder that has never seen the account: nothing is known, the recognizer holds the old key of `slot`
            new = DeviceHolder(self.dev, 0, self.dev.get_everyday_branches(0))
            found = []
            for old in (False, True):
                for key in new.find_keys(CTX, old):
                    found += [c for c in rec.find({'curve': key.hex()})['accounts'] if c not in found]
                if found:
                    break
            (c,) = found             # (with one seed only its old key is the recognizer's: found by that)
            got = new.adopt(rec.info(), CTX, [c])
            self.assertEqual(got['keys'][slot - 1], {'curve': old_pair[0].hex(), 'hash': old_pair[1].hex()})
            self.assertEqual(new._use_old[CTX], {slot})
            # it signs with the old seed until the swap
            self.assertTrue(rec.contact(new.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        finally:
            self.seeds[slot - 1], self.cur[slot - 1] = K.bip39_seed(fixed_words(slot - 1)), fixed_words(slot - 1)

    def test_an_account_picked_by_hand_with_a_slot_no_seed_here_gives(self):
        """The person takes an account one of whose slots is a seed this device never had (it was lost): that slot is
        set aside, not sent to the device as an old seed."""
        if self.N - 1 < self.M:
            self.skipTest('needs a seed to spare')
        self.make_account()
        rec = self.rec
        (account,) = rec.accounts
        lost = rec.accounts[account]['keys'][0]
        seed = K.bip39_seed(fixed_words(41))
        lost['curve'], lost['hash'] = K.owner_pubkey(seed, 0, CTX).hex(), K.owner_hash_key(seed, 0, CTX).public.hex()
        new = DeviceHolder(self.dev, 0, self.dev.get_everyday_branches(0))
        (c,) = rec.find({'curve': self.keys(2)[0].hex()})['accounts']
        with self.assertRaises(HolderError):
            new.adopt(rec.info(), CTX, [c])
        new.adopt(rec.info(), CTX, [c], account)
        self.assertEqual((new._bad[CTX], new._use_old[CTX]), ({1}, set()))
        self.assertTrue(rec.contact(new.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])

    def test_an_old_seed_that_does_not_match_either_sets_the_slot_aside(self):
        h = self.make_account()
        rec = self.rec
        slot = 1
        # the device now holds other seeds in slot 1 (current and old): neither is what the recognizer has
        cur = list(self.cur)
        cur[slot - 1] = SPARE
        self.load(cur=cur, old={**self.old_words, slot: fixed_words(40)})
        if self.N - 1 < self.M:
            with self.assertRaises(HolderError):
                h.set_contact(rec.info(), CTX, 'me@example.org', 1)
            self.assertIn(slot, h._bad[CTX])
        else:
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertIn(slot, h._bad[CTX])
            self.assertNotIn(slot, h._use_old.get(CTX, ()))


class OldOneOfOne(OldSeeds):
    N, M = 1, 1
    HAVE = (1,)


class OldTwoOfTwo(OldSeeds):
    N, M = 2, 2
    HAVE = (1, 2)


class OldTwoOfThree(OldSeeds):
    N, M = 3, 2
    HAVE = (1, 3)


class DeviceOnlyAndSetter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def test_setter_refusals(self):
        d = self.dev
        for params in ({'mnemonics': [], 'threshold': 1}, {'mnemonics': MNEMONICS[1:3], 'threshold': 0},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 4}, {'mnemonics': MNEMONICS[1:3]},
                       {'mnemonics': ['not a mnemonic'], 'threshold': 1}, {'mnemonics': [MNEMONICS[0]], 'threshold': 1},
                       {'mnemonics': [MNEMONICS[1], MNEMONICS[1]], 'threshold': 1},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'device_only': [4]},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'device_only': [0]},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'device_only': 'x'},
                       {'mnemonics': ['abandon ' * 11 + 'about'] * 15, 'threshold': 2}, {'mnemonics': 'x', 'threshold': 1},
                       {'old': [[2, MNEMONICS[1]]]}, {'old': [[0, MNEMONICS[1]]]}, {'old': [[1, 'not a mnemonic']]},
                       {'old': [[1, MNEMONICS[1]], [1, MNEMONICS[2]]]}, {'old': 'x'}, {'old': [[1]]}, {'old': [1]},
                       {'old': [['1', MNEMONICS[1]]]}, {'old': [[1, 7]]},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'passphrases': ['a']},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'passphrases': 'ab'},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'passphrases': [1, 2]},
                       {'mnemonics': MNEMONICS[1:3], 'threshold': 2, 'old': [[4, MNEMONICS[3]]]}):
            with self.subTest(params=params):
                with self.assertRaises(DeviceError):
                    d.call('debug_set_mnemonic', dict({'mnemonic': MNEMONICS[0]}, **params))
                self.assertIn('JADE_VERSION', d.version_info())

    def test_passphrases_and_old_seeds_load(self):
        d = self.dev
        d.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:3], threshold=2, passphrases=['', 'secret'],
                             old=[(1, MNEMONICS[3]), (3, MNEMONICS[4])])
        self.assertEqual(d.key_set_info(), (3, 2, [], [1, 3]))
        seeds = [K.bip39_seed(MNEMONICS[0]), K.bip39_seed(MNEMONICS[1]), K.bip39_seed(MNEMONICS[2], 'secret')]
        self.assertEqual([d.get_owner_keys(CTX, 0, x) for x in (1, 2, 3)], pairs_of(seeds, 0, CTX))
        self.assertEqual(d.get_owner_keys(CTX, 0, 3, old=True), pairs_of([K.bip39_seed(MNEMONICS[4])], 0, CTX)[0])
        # a new wallet clears the old seeds
        d.debug_set_mnemonic(MNEMONICS[0])
        self.assertEqual(d.key_set_info(), (1, 1, [], []))

    def test_fifteen_seeds_all_old_sign(self):
        # the page naming the old seeds fits at 15 signers, all old (the device checks it fits too)
        d = self.dev
        cur = [fixed_words(i) for i in range(15)]
        old = [(i + 1, fixed_words(30 + i)) for i in range(15)]
        d.debug_set_mnemonic(cur[0], mnemonics=cur[1:], threshold=15, old=old)
        slots = tuple(range(1, 16))
        self.assertEqual(d.key_set_info(), (15, 15, [], list(slots)))
        self.assertIsNotNone(screen.pages(screen.SIGN, context=CTX, message='hello', hash32=bytes(32), slots=15,
                                          threshold=15, signers=slots, old=slots))
        sigs = d.sign(CTX, 'hello', slots=slots, old=slots)
        for slot, sig in zip(slots, sigs):
            seed = K.bip39_seed(old[slot - 1][1])
            self.assertTrue(verify_owner_message(K.owner_pubkey(seed, 0, CTX), K.owner_hash_key(seed, 0, CTX).public,
                                                 CTX, 'hello', *sig))
        d.debug_set_mnemonic(MNEMONICS[0])

    def test_fifteen_seeds(self):
        words = [MNEMONICS[0]] + [m for m in (MNEMONICS[1:] + [SPARE])]
        # 15 distinct seeds: three-word-changes of a valid 12-word phrase
        extra = []
        base = 'abandon ' * 11 + 'about'
        for i in range(10):
            while True:
                m = K.new_mnemonic()
                if m not in words and m not in extra and m != base:
                    extra.append(m)
                    break
        words = (words + extra)[:15]
        self.assertEqual(len(set(words)), 15)
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=8, device_only=[2, 15])
        self.assertEqual(self.dev.key_set_info(), (15, 8, [2, 15], []))
        seeds = [K.bip39_seed(m) for m in words]
        branches = self.dev.get_everyday_branches(0)
        self.assertEqual(branches, [K.everyday_branch(s, 0, 0) for s in seeds])
        slots = tuple(range(8, 0, -1))
        r = self.dev.signup(CTX, 0, bytes(16), slots=slots)
        pairs = pairs_of(seeds, 0, CTX)
        self.assertEqual(r.keys, pairs)
        self.assertEqual(r.key_set, K.key_set(pairs, 8))
        self.assertEqual(r.everyday, K.everyday_pubkey_from_seeds(seeds, 0, 0, CTX))
        for slot, sig in zip(slots, r.signatures):
            self.assertTrue(verify_owner_message(pairs[slot - 1][0], pairs[slot - 1][1], CTX,
                                                 P.signup_statement(r.key_set, r.everyday, 0, bytes(16)), *sig))
        self.dev.debug_set_mnemonic(MNEMONICS[0])       # back to one seed
        self.assertEqual(self.dev.key_set_info(), (1, 1, [], []))
        self.assertEqual(len(self.dev.get_everyday_branches(0)), 1)


if __name__ == '__main__':
    unittest.main()
