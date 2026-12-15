"""End-to-end tests against a running device: libjade, QEMU, or real hardware.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device
  DEVICE=serial:/dev/ttyACM0 python3 -m unittest tests.test_device

Needs a debug build (debug_set_mnemonic loads the test seed).  On a CI build
the device approves every screen by itself; on real hardware each signing
test waits for you to step through the screens and approve (or reject, for
the one test that asks you to).

Every key and signature is checked byte-for-byte against the independent
Python implementation of the derivation and of the anti-exfil standard.
"""

import os
import random
import unittest

from authority import cbor
from authority.device import Device, DeviceError
from authority.keys import bip39_seed, context_pubkey, context_seckey
from authority.secp import ae_host_commit, ae_host_verify, ae_sign, ae_signer_commit, schnorr_verify
from authority.statement import CAVEAT_MAX, CAVEAT_ONEOF, Caveat, Grant, Intent, StatementError, parse, statement_id
from authority.verify import Verifier
from authority.agent import Delegate, SoftwareKey

MNEMONIC = 'abandon ' * 11 + 'about'
SEED = bip39_seed(MNEMONIC)
BAD_PARAMETERS = -32602
PROTOCOL_ERROR = -32001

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

    def sign_fixed(self, data, rho):
        """Run the two-step exchange with chosen entropy and check every byte
        against the reference implementation."""
        st = parse(data)
        sk = context_seckey(SEED, st.context, st.key_index)
        sid = statement_id(data)
        hc = ae_host_commit(rho)
        reply = self.dev.call('authority_sign', {'statement': data, 'ae_host_commitment': hc})
        self.assertEqual(reply['id'], sid)
        self.assertEqual(reply['pubkey'], context_pubkey(SEED, st.context, st.key_index))
        self.assertEqual(reply['signer_commitment'], ae_signer_commit(sid, sk, hc))
        sig = self.dev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(sig, ae_sign(sid, sk, rho))
        self.assertTrue(ae_host_verify(sid, reply['pubkey'], sig, rho, reply['signer_commitment']))
        return sig

    # -- keys ------------------------------------------------------------

    def test_pubkeys_match_reference(self):
        for ctx, idx in [('bank.example', 0), ('bank.example', 1), ('agent:homelab', 0), ('a', 0x7FFFFFFF),
                         ('x' * 64, 5), ('ssh://me@host', 0)]:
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

    def test_sign_intent_exact(self):
        data = Intent(context='bank.example', action='pay', fields=[('amount', '400'), ('to', 'Acme Travel')],
                      expires=1900000000, nonce=os.urandom(16)).encode()
        for rho in [bytes(32), b'\xff' * 32, os.urandom(32)]:
            self.sign_fixed(data, rho)

    def test_widest_text_still_signs(self):
        # Values too wide for one screen continue on more pages; nothing is refused or cut
        for ctx in ['m' * 64, 'w' * 64, '@' * 64]:
            self.assertEqual(self.dev.get_pubkey(ctx, 7), context_pubkey(SEED, ctx, 7))
        i = Intent(context='m' * 64, action='w' * 32, key_index=3, expires=2**40 - 1, nonce=b'\xab' * 64,
                   fields=[('W' * 20, 'W' * 64)] + [(f'M{k}', 'M' * 64) for k in range(9)])
        g = Grant(context='w' * 64, delegate=SoftwareKey().pubkey, name='W' * 32, actions=['m' * 32] * 1,
                  caveats=[Caveat(CAVEAT_ONEOF, 'W' * 20, ['W' * 64, 'M' * 64, '@' * 64])], expires=2**40 - 1,
                  depth=3)
        for data in [i.encode(), g.encode()]:
            self.sign_fixed(data, os.urandom(32))

    def test_sign_many_exact(self):
        r = random.Random(11)
        for i in range(12):
            data = Intent(context=f'ctx{i}.example', action='act', key_index=r.choice([0, 1, 77]),
                          fields=[('n', str(i))]).encode()
            self.sign_fixed(data, r.randbytes(32))

    def test_sign_grant_and_verify_chain(self):
        agent_key = SoftwareKey()
        g = Grant(context='bank.example', delegate=agent_key.pubkey, name='travel agent', actions=['pay'],
                  caveats=[Caveat(CAVEAT_MAX, 'amount', 400)], expires=1900000000)
        gdata = g.encode()
        gsig = self.dev.sign(gdata)
        v = Verifier('bank.example')
        v.enrol(self.dev.get_pubkey('bank.example'))
        agent = Delegate(agent_key, [(gdata, gsig)])
        d, s = agent.sign_intent(Intent(context='bank.example', action='pay', fields=[('amount', '399')]))
        self.assertEqual(v.verify(d, s, agent.chain, now=1800000000).intent.action, 'pay')
        d, s = agent.sign_intent(Intent(context='bank.example', action='pay', fields=[('amount', '401')]))
        with self.assertRaises(Exception):
            v.verify(d, s, agent.chain, now=1800000000)

    def test_same_rho_same_signature(self):
        # Retrying with the same entropy must give the same nonce, never a new one
        data = Intent(context='retry.example', action='x').encode()
        rho = os.urandom(32)
        self.assertEqual(self.sign_fixed(data, rho), self.sign_fixed(data, rho))

    # -- refusals ------------------------------------------------------

    def test_refuses_malformed_statements(self):
        pk = context_pubkey(SEED, 'z')
        cases = [
            b'', b'\x00', b'\xa0', cbor.encode({0: 1, 1: 'a', 2: 0}),
            cbor.encode({0: 1, 1: 'A', 2: 0, 3: 'x'}),
            cbor.encode({0: 1, 1: 'a', 2: 0, 3: 'x'}) + b'\x00',
            cbor.encode({0: 1, 1: 'a', 2: 0, 3: 'x', 4: [['a', 'b\nc']]}),
            cbor.encode({0: 2, 1: 'a', 2: 0, 3: pk, 4: 'n', 5: ['x'], 7: 5, 9: b'\x00' * 32}),  # parent
            cbor.encode({0: 2, 1: 'a', 2: 0, 3: b'\x00' * 32, 4: 'n', 5: ['x'], 7: 5}),  # x=0 not on curve
            cbor.encode({0: 2, 1: 'a', 2: 0, 3: b'\xff' * 32, 4: 'n', 5: ['x'], 7: 5}),  # x >= p
            b'\xa4' + bytes(1500),
        ]
        hc = ae_host_commit(os.urandom(32))
        for data in cases:
            with self.subTest(data=data[:40].hex()):
                self.rpc_error('authority_sign', {'statement': data, 'ae_host_commitment': hc}, BAD_PARAMETERS)

    def test_refuses_bad_params(self):
        data = Intent(context='a', action='x').encode()
        hc = ae_host_commit(os.urandom(32))
        for params in [{}, {'statement': data}, {'ae_host_commitment': hc},
                       {'statement': data, 'ae_host_commitment': hc[:31]},
                       {'statement': data, 'ae_host_commitment': hc + b'\x00'},
                       {'statement': data.hex(), 'ae_host_commitment': hc},
                       {'statement': data, 'ae_host_commitment': hc.hex()}]:
            with self.subTest(params=list(params)):
                self.rpc_error('authority_sign', params, BAD_PARAMETERS)

    def test_wrong_entropy_gives_no_signature(self):
        data = Intent(context='a', action='x').encode()
        rho = os.urandom(32)
        self.dev.call('authority_sign', {'statement': data, 'ae_host_commitment': ae_host_commit(rho)})
        self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)}, BAD_PARAMETERS)

    def test_entropy_wrong_length(self):
        data = Intent(context='a', action='x').encode()
        rho = os.urandom(32)
        self.dev.call('authority_sign', {'statement': data, 'ae_host_commitment': ae_host_commit(rho)})
        self.rpc_error('authority_signature', {'ae_host_entropy': rho[:16]}, BAD_PARAMETERS)

    def test_unexpected_second_message(self):
        data = Intent(context='a', action='x').encode()
        self.dev.call('authority_sign', {'statement': data, 'ae_host_commitment': ae_host_commit(os.urandom(32))})
        self.rpc_error('get_version_info', None, PROTOCOL_ERROR)

    def test_signature_without_sign(self):
        self.rpc_error('authority_signature', {'ae_host_entropy': os.urandom(32)})

    def test_mutated_statements_match_reference(self):
        """The device accepts exactly what the reference parser accepts."""
        r = random.Random(3)
        base = [Intent(context='m.example', action='pay', fields=[('amount', '5'), ('to', 'Bo')]).encode(),
                Grant(context='m.example', delegate=context_pubkey(SEED, 'd'), name='n', actions=['pay'],
                      caveats=[Caveat(CAVEAT_MAX, 'amount', 9)], expires=1900000000).encode()]
        n_accept = n_reject = 0
        for _ in range(int(os.environ.get('MUTATIONS', '150'))):
            b = bytearray(r.choice(base))
            i = r.randrange(len(b))
            op = r.randrange(4)
            if op == 0:
                b[i] ^= 1 << r.randrange(8)
            elif op == 1:
                b[i] = r.randrange(256)
            elif op == 2:
                del b[i]
            else:
                b.insert(i, r.randrange(256))
            data = bytes(b)
            try:
                st = parse(data, allow_parent=False)
                ok = not (st.type == 2 and not _on_curve(st.delegate))
            except StatementError:
                ok = False
            rho = os.urandom(32)
            if ok:
                n_accept += 1
                self.sign_fixed(data, rho)
            else:
                n_reject += 1
                self.rpc_error('authority_sign', {'statement': data, 'ae_host_commitment': ae_host_commit(rho)},
                               BAD_PARAMETERS)
        self.assertGreater(n_reject, 0)

    @unittest.skipUnless(INTERACTIVE, 'needs a person at the device')
    def test_user_rejects(self):
        print('\n>>> On the device: REJECT this request (press the X button) <<<')
        data = Intent(context='reject.example', action='press-reject').encode()
        with self.assertRaises(DeviceError) as cm:
            self.dev.sign(data)
        self.assertEqual(cm.exception.code, -32000)


def _on_curve(x32):
    from authority.secp import lift_x
    return lift_x(int.from_bytes(x32, 'big')) is not None


if __name__ == '__main__':
    unittest.main()
