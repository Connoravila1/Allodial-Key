"""End-to-end tests against a running device: libjade, QEMU, or real hardware.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device
  DEVICE=serial:/dev/ttyACM0 INTERACTIVE=1 python3 -m unittest tests.test_device

Needs a debug build (debug_set_mnemonic loads the public test seed).  On a CI
build the device approves every screen by itself; on real hardware each
request waits for the buttons.

Every key and signature is checked byte-for-byte against the independent
Python implementation of the key tree (authority/keys.py) and of the
anti-exfil standard (authority/secp.py).
"""

import os
import random
import unittest

from authority import keys as K
from authority import screen
from authority.device import Device, DeviceError
from authority.message import MessageError, context_valid, message_hash, message_valid, verify, verify_replace
from authority.secp import ae_host_commit, ae_host_verify, ae_sign, ae_signer_commit, schnorr_sign, xonly_pubkey

MNEMONIC = 'abandon ' * 11 + 'about'
SEED = K.bip39_seed(MNEMONIC)
BAD_PARAMETERS = -32602
PROTOCOL_ERROR = -32001
USER_CANCELLED = -32000
MAXI = 2**31 - 1

INTERACTIVE = os.environ.get('INTERACTIVE') == '1'


def connect():
    spec = os.environ.get('DEVICE', 'tcp:localhost:30121')
    kind, _, rest = spec.partition(':')
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    if kind == 'serial':
        noise = os.environ.get('NOISE_LOG')  # keep any non-message output (boot or panic text)
        if noise:
            f = open(noise, 'ab', buffering=0)
            return Device.serial(rest, on_noise=f.write)
        return Device.serial(rest)
    raise ValueError(spec)


class DeviceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        cls.dev.debug_set_mnemonic(MNEMONIC)

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def rpc_error(self, method, params, code=None):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call(method, params)
        if code is not None:
            self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.alive()
        return cm.exception

    def exchange(self, method, params, seckey, expect_id, rho):
        """Run the two-step anti-exfil exchange with chosen entropy and check
        every byte against the reference."""
        pk = xonly_pubkey(seckey)
        reply = self.dev.call(method, dict(params, ae_host_commitment=ae_host_commit(rho)))
        self.assertEqual(reply['id'], expect_id)
        self.assertEqual(reply['pubkey'], pk)
        self.assertEqual(reply['signer_commitment'], ae_signer_commit(expect_id, seckey, ae_host_commit(rho)))
        sig = self.dev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(sig, ae_sign(expect_id, seckey, rho))
        self.assertTrue(ae_host_verify(expect_id, pk, sig, rho, reply['signer_commitment']))
        return reply, sig

    def sign_exact(self, context, message, rho, wallet=0):
        params = {'context': context, 'message': message}
        if wallet:
            params['wallet'] = wallet
        _, sig = self.exchange('authority_sign', params, K.owner_seckey(SEED, wallet, context),
                               message_hash(context, message), rho)
        self.assertTrue(verify(K.owner_pubkey(SEED, wallet, context), context, message, sig))
        return sig

    # -- the tree ----------------------------------------------------------

    def test_watchonly_matches_reference(self):
        for w in (0, 1, 7, MAXI):
            with self.subTest(wallet=w):
                self.assertEqual(self.dev.get_watchonly(w), K.watchonly_key(SEED, w))

    def test_owner_keys_three_ways(self):
        """Device, seed and watch-only key all give the same owner key."""
        for w in (0, 3):
            cc, pk = self.dev.get_watchonly(w)
            for ctx in ['bank.example', 'a', 'x' * 64, 'ssh://me@host', 'agent:homelab/1']:
                with self.subTest(wallet=w, ctx=ctx):
                    dev = self.dev.get_pubkey(ctx, w)
                    self.assertEqual(dev, K.owner_pubkey(SEED, w, ctx))
                    self.assertEqual(dev, K.owner_pubkey_from_watchonly(cc, pk, ctx))

    def test_wallets_are_separate(self):
        cc0, pk0 = self.dev.get_watchonly(0)
        k1 = self.dev.get_pubkey('bank.example', 1)
        self.assertNotEqual(self.dev.get_pubkey('bank.example', 0), k1)
        self.assertNotEqual(K.owner_pubkey_from_watchonly(cc0, pk0, 'bank.example'), k1)

    def test_everyday_matches_reference(self):
        for w, g in [(0, 0), (0, 1), (2, 5), (MAXI, MAXI)]:
            with self.subTest(wallet=w, generation=g):
                cc, k = self.dev.get_everyday(g, w)
                self.assertEqual((cc, k), K.everyday_branch(SEED, w, g))
                ek = K.everyday_seckey_from_branch(cc, k, 'bank.example')
                self.assertEqual(xonly_pubkey(ek), K.everyday_pubkey(SEED, w, g, 'bank.example'))
                self.assertNotEqual(xonly_pubkey(ek), K.owner_pubkey(SEED, w, 'bank.example'))

    # -- owner signatures --------------------------------------------------

    def test_sign_exact(self):
        for rho in [bytes(32), b'\xff' * 32, os.urandom(32)]:
            self.sign_exact('bank.example', 'Pay 400 USD to Acme Travel', rho)

    def test_sign_many_exact(self):
        r = random.Random(11)
        for i in range(12):
            self.sign_exact(f'ctx{i}.example', f'message {i}: ' + 'x' * r.randint(0, 40), r.randbytes(32),
                            r.choice([0, 1, 77, MAXI]))

    def test_longest_and_widest_sign(self):
        for ctx, msg in [('m' * 64, 'W' * 512), ('w' * 64, 'i' * 512), ('a', ('ab ' * 170).strip())]:
            with self.subTest(msg=msg[:10]):
                self.sign_exact(ctx, msg, os.urandom(32), 3)

    def test_same_rho_same_signature(self):
        rho = os.urandom(32)
        self.assertEqual(self.sign_exact('retry.example', 'same', rho), self.sign_exact('retry.example', 'same', rho))

    def test_client_sign(self):
        cc, pk = self.dev.get_watchonly(0)
        owner = K.owner_pubkey_from_watchonly(cc, pk, 'client.example')
        sig = self.dev.sign('client.example', 'Hello from the client', expect_pubkey=owner)
        self.assertTrue(verify(owner, 'client.example', 'Hello from the client', sig))
        self.assertFalse(verify(owner, 'client.example', 'Hello from the client!', sig))
        self.assertFalse(verify(owner, 'other.example', 'Hello from the client', sig))

    # -- surviving a leak ------------------------------------------------------

    def test_replace_exact(self):
        for w, g in [(0, 1), (4, 2), (0, MAXI)]:
            with self.subTest(wallet=w, generation=g):
                ctx = 'bank.example'
                new = K.everyday_pubkey(SEED, w, g, ctx)
                params = {'context': ctx, 'generation': g}
                if w:
                    params['wallet'] = w
                reply, sig = self.exchange('authority_replace', params, K.owner_seckey(SEED, w, ctx),
                                           K.replace_hash(ctx, g, new), os.urandom(32))
                self.assertEqual(reply['everyday_pubkey'], new)
                self.assertTrue(verify_replace(K.owner_pubkey(SEED, w, ctx), ctx, g, new, sig))
                self.assertFalse(verify_replace(K.owner_pubkey(SEED, w, ctx), ctx, g + 1 if g < MAXI else 0, new, sig))

    def test_leak_story(self):
        """A computer gets generation 0, signs day to day, leaks; the device
        moves the context to generation 1; a verifier that stored only the
        owner key (from the watch-only key) accepts the new key and not the old."""
        ctx = 'shop.example'
        cc, pk = self.dev.get_watchonly(0)
        owner = K.owner_pubkey_from_watchonly(cc, pk, ctx)  # what the verifier stores at sign-up
        bcc, bk = self.dev.get_everyday(0)
        old_sk = K.everyday_seckey_from_branch(bcc, bk, ctx)
        old_pk = xonly_pubkey(old_sk)
        current = old_pk  # what the verifier accepts day to day
        msg = 'Log in at 09:00'
        self.assertTrue(verify(current, ctx, msg, schnorr_sign(message_hash(ctx, msg), old_sk, os.urandom(32))))

        new_pk, rsig = self.dev.replace(ctx, 1, expect_pubkey=owner)
        self.assertTrue(verify_replace(owner, ctx, 1, new_pk, rsig))
        current = new_pk
        self.assertFalse(verify(current, ctx, msg, schnorr_sign(message_hash(ctx, msg), old_sk, os.urandom(32))))
        ncc, nk = self.dev.get_everyday(1)
        new_sk = K.everyday_seckey_from_branch(ncc, nk, ctx)
        self.assertEqual(xonly_pubkey(new_sk), new_pk)
        self.assertTrue(verify(current, ctx, msg, schnorr_sign(message_hash(ctx, msg), new_sk, os.urandom(32))))
        # The leaked branch cannot forge the replacement: only the owner key can
        forged = schnorr_sign(K.replace_hash(ctx, 2, old_pk), old_sk, os.urandom(32))
        self.assertFalse(verify_replace(owner, ctx, 2, old_pk, forged))

    # -- refusals --------------------------------------------------------------

    def test_refuses_bad_params(self):
        hc = ae_host_commit(os.urandom(32))
        sign = {'context': 'a', 'message': 'm', 'ae_host_commitment': hc}
        repl = {'context': 'a', 'generation': 1, 'ae_host_commitment': hc}
        cases = [
            ('authority_get_pubkey', {}), ('authority_get_pubkey', {'context': ''}),
            ('authority_get_pubkey', {'context': 'Bank.example'}), ('authority_get_pubkey', {'context': 'a b'}),
            ('authority_get_pubkey', {'context': 'x' * 65}), ('authority_get_pubkey', {'context': b'bank'}),
            ('authority_get_pubkey', {'context': 'bаnk'}), ('authority_get_pubkey', {'context': 'a\x00b'}),
            ('authority_replace', dict(repl, context='a\x00')), ('authority_get_pubkey', {'context': 'a', 'wallet': 2**31}),
            ('authority_get_pubkey', {'context': 'a', 'wallet': -1}),
            ('authority_get_pubkey', {'context': 'a', 'wallet': 'zero'}),
            ('authority_get_watchonly', {'wallet': 2**31}), ('authority_get_watchonly', {'wallet': b'\x00'}),
            ('authority_get_everyday', {}), ('authority_get_everyday', {'generation': 2**31}),
            ('authority_get_everyday', {'generation': -1}), ('authority_get_everyday', {'generation': 0, 'wallet': 2**31}),
            ('authority_sign', {}), ('authority_sign', dict(sign, ae_host_commitment=hc[:31])),
            ('authority_sign', dict(sign, ae_host_commitment=hc + b'\x00')),
            ('authority_sign', dict(sign, ae_host_commitment=hc.hex())), ('authority_sign', dict(sign, message=b'm')),
            ('authority_sign', dict(sign, context='A')), ('authority_sign', dict(sign, wallet=2**31)),
            ('authority_sign', {k: v for k, v in sign.items() if k != 'message'}),
            ('authority_replace', {}), ('authority_replace', {k: v for k, v in repl.items() if k != 'generation'}),
            ('authority_replace', dict(repl, generation=2**31)), ('authority_replace', dict(repl, context='')),
            ('authority_replace', dict(repl, ae_host_commitment=hc[:31])), ('authority_replace', dict(repl, wallet=-1)),
        ]
        for method, params in cases:
            with self.subTest(method=method, params=sorted(params)):
                self.rpc_error(method, params, BAD_PARAMETERS)

    def test_refuses_bad_messages(self):
        hc = ae_host_commit(os.urandom(32))
        for msg in ['', ' lead', 'trail ', 'two  spaces', 'line\nbreak', 'tab\t', 'x' * 513, 'café', 'nul\x00']:
            with self.subTest(msg=msg[:12]):
                self.rpc_error('authority_sign', {'context': 'a', 'message': msg, 'ae_host_commitment': hc},
                               BAD_PARAMETERS)

    def test_refuses_undisplayable(self):
        msg = 'a b ' * 40 + 'a'  # no line break possible without hiding a space
        self.assertTrue(message_valid(msg))
        self.assertIsNone(screen.pages(screen.SIGN, context='a', message=msg))
        e = self.rpc_error('authority_sign', {'context': 'a', 'message': msg,
                                              'ae_host_commitment': ae_host_commit(os.urandom(32))}, BAD_PARAMETERS)
        self.assertIn('displayed', e.message)
        with self.assertRaises(MessageError):
            self.dev.sign('a', msg)  # the client refuses before sending

    def test_random_inputs_match_reference(self):
        """The device signs exactly what the host rules say it can show."""
        r = random.Random(3)
        alph = 'abW i.: Mx'
        n_sign = n_refuse = 0
        for _ in range(int(os.environ.get('RANDOM_N', '60'))):
            ctx = r.choice(['a', 'bank.example', 'B', 'x' * 65, 'ok-' + str(r.randint(0, 99))])
            msg = ''.join(r.choice(alph) for _ in range(r.choice([r.randint(0, 10), r.randint(500, 514)])))
            rho = os.urandom(32)
            if context_valid(ctx) and message_valid(msg) and \
                    screen.pages(screen.SIGN, context=ctx, message=msg) is not None:
                n_sign += 1
                self.sign_exact(ctx, msg, rho)
            else:
                n_refuse += 1
                self.rpc_error('authority_sign', {'context': ctx, 'message': msg,
                                                  'ae_host_commitment': ae_host_commit(rho)}, BAD_PARAMETERS)
        self.assertGreater(n_sign, 0)
        self.assertGreater(n_refuse, 0)

    def test_wrong_entropy_gives_no_signature(self):
        for method, params in [('authority_sign', {'context': 'a', 'message': 'x'}),
                               ('authority_replace', {'context': 'a', 'generation': 1})]:
            self.dev.call(method, dict(params, ae_host_commitment=ae_host_commit(os.urandom(32))))
            self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)}, BAD_PARAMETERS)

    def test_entropy_wrong_length(self):
        rho = os.urandom(32)
        self.dev.call('authority_sign', {'context': 'a', 'message': 'x', 'ae_host_commitment': ae_host_commit(rho)})
        self.rpc_error('authority_signature', {'ae_host_entropy': rho[:16]}, BAD_PARAMETERS)

    def test_unexpected_second_message(self):
        self.dev.call('authority_replace', {'context': 'a', 'generation': 1,
                                            'ae_host_commitment': ae_host_commit(os.urandom(32))})
        self.rpc_error('get_version_info', None, PROTOCOL_ERROR)

    def test_signature_without_sign(self):
        self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)})

    @unittest.skipUnless(INTERACTIVE, 'needs a person at the device')
    def test_user_rejects(self):
        print('\n>>> On the device: REJECT this request (press X) <<<')
        with self.assertRaises(DeviceError) as cm:
            self.dev.get_everyday(9)
        self.assertEqual(cm.exception.code, USER_CANCELLED)


if __name__ == '__main__':
    unittest.main()
