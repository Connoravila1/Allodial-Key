"""End-to-end tests against a running device: libjade, QEMU, or real hardware.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device
  DEVICE=serial:/dev/ttyACM0 INTERACTIVE=1 python3 -m unittest tests.test_device.DeviceTests.test_sign_exact

Needs a debug build (debug_set_mnemonic loads the public test seed).  On a CI
build the device approves every screen by itself; on real hardware each
signing waits for you to read the pages and accept (or reject, for the one
test that asks you to).

Every key and signature is checked byte-for-byte against the independent
Python implementation of the derivation and of the anti-exfil standard.
"""

import os
import random
import unittest

from authority.device import Device, DeviceError
from authority.keys import bip39_seed, context_pubkey, context_seckey
from authority.message import MessageError, context_valid, message_hash, message_valid, verify
from authority.screen import message_pages
from authority.secp import ae_host_commit, ae_host_verify, ae_sign, ae_signer_commit

MNEMONIC = 'abandon ' * 11 + 'about'
SEED = bip39_seed(MNEMONIC)
BAD_PARAMETERS = -32602
PROTOCOL_ERROR = -32001
USER_CANCELLED = -32000

INTERACTIVE = os.environ.get('INTERACTIVE') == '1'


def connect():
    spec = os.environ.get('DEVICE', 'tcp:localhost:30121')
    kind, _, rest = spec.partition(':')
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    if kind == 'serial':
        return Device.serial(rest)
    raise ValueError(spec)


def sign_params(context, message, rho, index=0):
    p = {'context': context, 'message': message, 'ae_host_commitment': ae_host_commit(rho)}
    if index:
        p['index'] = index
    return p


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

    def sign_fixed(self, context, message, rho, index=0):
        """Run the two-step exchange with chosen entropy and check every byte
        against the reference implementation."""
        sk = context_seckey(SEED, context, index)
        pk = context_pubkey(SEED, context, index)
        mh = message_hash(context, index, message)
        reply = self.dev.call('authority_sign', sign_params(context, message, rho, index))
        self.assertEqual(reply['id'], mh)
        self.assertEqual(reply['pubkey'], pk)
        self.assertEqual(reply['signer_commitment'], ae_signer_commit(mh, sk, ae_host_commit(rho)))
        sig = self.dev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(sig, ae_sign(mh, sk, rho))
        self.assertTrue(ae_host_verify(mh, pk, sig, rho, reply['signer_commitment']))
        self.assertTrue(verify(pk, context, index, message, sig))
        return sig

    # -- keys ------------------------------------------------------------

    def test_pubkeys_match_reference(self):
        for ctx, idx in [('bank.example', 0), ('bank.example', 1), ('agent:homelab', 0), ('a', 0x7FFFFFFF),
                         ('x' * 64, 5), ('ssh://me@host', 0), ('m' * 64, 7), ('w' * 64, 0)]:
            with self.subTest(ctx=ctx, idx=idx):
                self.assertEqual(self.dev.get_pubkey(ctx, idx), context_pubkey(SEED, ctx, idx))

    def test_pubkey_bad_params(self):
        for params in [{}, {'context': ''}, {'context': 'Bank.example'}, {'context': 'a b'},
                       {'context': 'x' * 65}, {'context': b'bank'}, {'context': 'bаnk'},
                       {'context': 'a', 'index': 0x80000000}, {'context': 'a', 'index': -1},
                       {'context': 'a', 'index': 'zero'}]:
            with self.subTest(params=params):
                self.rpc_error('authority_get_pubkey', params, BAD_PARAMETERS)

    # -- signing -----------------------------------------------------------

    def test_sign_exact(self):
        for rho in [bytes(32), b'\xff' * 32, os.urandom(32)]:
            self.sign_fixed('bank.example', 'Pay 400 USD to Acme Travel', rho)

    def test_sign_many_exact(self):
        r = random.Random(11)
        for i in range(12):
            self.sign_fixed(f'ctx{i}.example', f'message {i}: ' + 'x' * r.randint(0, 40), r.randbytes(32),
                            r.choice([0, 1, 77, 0x7FFFFFFF]))

    def test_longest_and_widest_sign(self):
        for ctx, msg in [('m' * 64, 'W' * 512), ('w' * 64, 'i' * 512), ('a', ('ab ' * 170).strip())]:
            with self.subTest(msg=msg[:10]):
                self.sign_fixed(ctx, msg, os.urandom(32), 3)

    def test_same_rho_same_signature(self):
        # Retrying with the same entropy must give the same nonce, never a new one
        rho = os.urandom(32)
        self.assertEqual(self.sign_fixed('retry.example', 'same', rho), self.sign_fixed('retry.example', 'same', rho))

    def test_client_sign(self):
        pk = context_pubkey(SEED, 'client.example')
        sig = self.dev.sign('client.example', 'Hello from the client', expect_pubkey=pk)
        self.assertTrue(verify(pk, 'client.example', 0, 'Hello from the client', sig))
        self.assertFalse(verify(pk, 'client.example', 0, 'Hello from the client!', sig))
        self.assertFalse(verify(pk, 'other.example', 0, 'Hello from the client', sig))

    # -- refusals ------------------------------------------------------

    def test_refuses_bad_messages(self):
        rho = os.urandom(32)
        for msg in ['', ' lead', 'trail ', 'two  spaces', 'line\nbreak', 'tab\t', 'x' * 513, 'café', 'nul\x00']:
            with self.subTest(msg=msg[:12]):
                self.rpc_error('authority_sign', sign_params('a', msg, rho), BAD_PARAMETERS)

    def test_refuses_undisplayable(self):
        # Valid text, but no line break possible without hiding a space
        msg = 'a b ' * 40 + 'a'
        self.assertTrue(message_valid(msg))
        self.assertIsNone(message_pages('a', 0, msg, bytes(32)))
        e = self.rpc_error('authority_sign', sign_params('a', msg, os.urandom(32)), BAD_PARAMETERS)
        self.assertIn('displayed', e.message)
        with self.assertRaises(MessageError):
            self.dev.sign('a', msg)  # the client refuses before sending

    def test_refuses_bad_params(self):
        hc = ae_host_commit(os.urandom(32))
        base = {'context': 'a', 'message': 'm', 'ae_host_commitment': hc}
        variants = [{}, {'message': 'm', 'ae_host_commitment': hc}, {'context': 'a', 'ae_host_commitment': hc},
                    {'context': 'a', 'message': 'm'}, dict(base, ae_host_commitment=hc[:31]),
                    dict(base, ae_host_commitment=hc + b'\x00'), dict(base, ae_host_commitment=hc.hex()),
                    dict(base, message=b'm'), dict(base, context='A'), dict(base, context='x' * 65),
                    dict(base, index=0x80000000), dict(base, index=-1)]
        for params in variants:
            with self.subTest(params=sorted(params)):
                self.rpc_error('authority_sign', params, BAD_PARAMETERS)

    def test_random_inputs_match_reference(self):
        """The device signs exactly what the host rules say it can show."""
        r = random.Random(3)
        alph = 'abW i.: Mx'
        n_sign = n_refuse = 0
        for _ in range(int(os.environ.get('RANDOM_N', '80'))):
            ctx = r.choice(['a', 'bank.example', 'B', 'x' * 65, 'ok-' + str(r.randint(0, 99))])
            msg = ''.join(r.choice(alph) for _ in range(r.choice([r.randint(0, 10), r.randint(500, 514)])))
            rho = os.urandom(32)
            if context_valid(ctx) and message_valid(msg) and \
                    message_pages(ctx, 0, msg, message_hash(ctx, 0, msg)) is not None:
                n_sign += 1
                self.sign_fixed(ctx, msg, rho)
            else:
                n_refuse += 1
                self.rpc_error('authority_sign', sign_params(ctx, msg, rho), BAD_PARAMETERS)
        self.assertGreater(n_sign, 0)
        self.assertGreater(n_refuse, 0)

    def test_wrong_entropy_gives_no_signature(self):
        self.dev.call('authority_sign', sign_params('a', 'x', os.urandom(32)))
        self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)}, BAD_PARAMETERS)

    def test_entropy_wrong_length(self):
        rho = os.urandom(32)
        self.dev.call('authority_sign', sign_params('a', 'x', rho))
        self.rpc_error('authority_signature', {'ae_host_entropy': rho[:16]}, BAD_PARAMETERS)

    def test_unexpected_second_message(self):
        self.dev.call('authority_sign', sign_params('a', 'x', os.urandom(32)))
        self.rpc_error('get_version_info', None, PROTOCOL_ERROR)

    def test_signature_without_sign(self):
        self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)})

    @unittest.skipUnless(INTERACTIVE, 'needs a person at the device')
    def test_user_rejects(self):
        print('\n>>> On the device: REJECT this message (press X) <<<')
        with self.assertRaises(DeviceError) as cm:
            self.dev.sign('reject.example', 'Press X to reject this')
        self.assertEqual(cm.exception.code, USER_CANCELLED)


if __name__ == '__main__':
    unittest.main()
