"""Cases from the device fuzzing (fuzz_device.py), in test_device.py's style:

  DEVICE=tcp:127.0.0.1:30133 python3 -m unittest tests.fuzz_device.test_regressions
"""
import os
import unittest

from authority import keys as K
from authority.device import DeviceError
from authority.message import message_hash
from authority.secp import ae_host_commit, ae_host_verify
from tests.fuzz_device import fuzz_device as F
from tests.test_device import BAD_PARAMETERS, MNEMONIC, PROTOCOL_ERROR, connect


@unittest.skipUnless(os.environ.get('DEVICE'), 'set DEVICE to run against a device')
class Regressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = connect()
        cls.dev.debug_set_mnemonic(MNEMONIC)

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def refused(self, method, params, code):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call(method, params)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.alive()

    def test_deeply_nested_request_is_dropped_and_harmless(self):
        """The wire layer (upstream) drops a message nested beyond about twenty levels without a reply, before
        any of our handlers runs; the device must still serve the next request (and keep a started exchange)."""
        deep = 1
        for _ in range(60):
            deep = [deep]
        f = F.Fuzzer(None, 1, self.dev)
        kind, _ = f.recv(f.send('authority_get_pubkey', {'context': 'a', 'x': deep}), 3)
        self.assertIn(kind, ('none', 'error'))
        f.resync()
        self.assertEqual(f.rpc('authority_get_pubkey', {'context': 'a'})[0], 'result')

    def test_wrong_entropy_ends_the_exchange(self):
        """A host that guesses entropy gets one try: the exchange is over after a mismatch."""
        rho = bytes(range(32))
        self.dev.call('authority_sign', {'context': 'a', 'message': 'hi', 'ae_host_commitment': ae_host_commit(rho)})
        self.refused('authority_signature', {'ae_host_entropy': bytes(32)}, BAD_PARAMETERS)
        self.refused('authority_signature', {'ae_host_entropy': rho}, PROTOCOL_ERROR)

    def test_new_request_mid_exchange_is_not_run(self):
        rho = bytes(range(32))
        self.dev.call('authority_sign', {'context': 'a', 'message': 'hi', 'ae_host_commitment': ae_host_commit(rho)})
        self.refused('authority_sign', {'context': 'a', 'message': 'other', 'ae_host_commitment': ae_host_commit(rho)},
                     PROTOCOL_ERROR)
        self.refused('authority_signature', {'ae_host_entropy': rho}, PROTOCOL_ERROR)

    def test_hash_parts_only_in_order(self):
        rho = bytes(range(32))
        rep = self.dev.call('authority_sign', {'context': 'a', 'message': 'hi', 'ae_host_commitment': ae_host_commit(rho)})
        sig = self.dev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertTrue(ae_host_verify(rep['id'], rep['pubkey'], sig['signature'], rho, rep['signer_commitment']))
        self.refused('authority_hash_signature', {'part': 1}, BAD_PARAMETERS)  # the exchange ends
        self.refused('authority_hash_signature', {'part': 0}, -32601)  # unknown method outside it

    def test_reused_commitment_gives_fresh_one_time_values(self):
        """The device is stateless, so it cannot refuse a host that reuses a commitment for a second message;
        the nonce and the hash signature's randomizer must differ, and a different entropy must still be refused."""
        rho = bytes(range(32))
        hc = ae_host_commit(rho)
        got = []
        for message in ('first', 'second'):
            rep = self.dev.call('authority_sign', {'context': 'a', 'message': message, 'ae_host_commitment': hc})
            self.assertEqual(rep['id'], message_hash('a', message))
            sig = self.dev.call('authority_signature', {'ae_host_entropy': rho})
            first = self.dev.call('authority_hash_signature', {'part': 0})
            for i in range(1, sig['hash_signature_parts']):
                self.dev.call('authority_hash_signature', {'part': i})
            got.append((rep['signer_commitment'], rep['hash_rdev'], sig['signature'][:32], first[:16]))
        for a, b in zip(*got):
            self.assertNotEqual(a, b)
        self.dev.call('authority_sign', {'context': 'a', 'message': 'third', 'ae_host_commitment': hc})
        self.refused('authority_signature', {'ae_host_entropy': bytes(32)}, BAD_PARAMETERS)

    def test_odd_index_values_are_refused(self):
        f = F.Fuzzer(None, 1, self.dev)
        for bad in (True, False, -1, 2**31, 2**32 - 1, 'x', b'x', [1], {}):
            for m, p in (('authority_get_watchonly', {'wallet': bad}), ('authority_get_everyday', {'generation': bad}),
                         ('authority_get_pubkey', {'context': 'a', 'wallet': bad})):
                self.assertEqual(f.rpc(m, p)[0], 'error', (m, bad))
        self.alive()
