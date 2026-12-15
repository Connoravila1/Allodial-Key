import csv
import os
import unittest

from authority import secp
from authority.keys import bip39_seed, ckd_priv, context_path, context_pubkey, derive, master_key, HARDENED

HERE = os.path.dirname(__file__)


class Bip340Vectors(unittest.TestCase):
    def test_official_vectors(self):
        with open(os.path.join(HERE, 'vectors', 'bip340.csv')) as f:
            rows = list(csv.DictReader(f))
        self.assertGreaterEqual(len(rows), 15)
        for row in rows:
            pk = bytes.fromhex(row['public key'])
            msg = bytes.fromhex(row['message'])
            sig = bytes.fromhex(row['signature'])
            want = row['verification result'] == 'TRUE'
            with self.subTest(index=row['index']):
                if row['secret key']:
                    sk = bytes.fromhex(row['secret key'])
                    self.assertEqual(secp.xonly_pubkey(sk), pk)
                    self.assertEqual(secp.schnorr_sign(msg, sk, bytes.fromhex(row['aux_rand'])), sig)
                self.assertEqual(secp.schnorr_verify(msg, pk, sig), want)


class AntiExfil(unittest.TestCase):
    def setUp(self):
        self.sk = secp.tagged_hash('test', b'sk')
        self.pk = secp.xonly_pubkey(self.sk)
        self.msg = secp.tagged_hash('test', b'msg')

    def run_protocol(self, rho):
        c = secp.ae_host_commit(rho)
        r0 = secp.ae_signer_commit(self.msg, self.sk, c)
        sig = secp.ae_sign(self.msg, self.sk, rho)
        return r0, sig

    def test_roundtrip_many(self):
        for i in range(20):
            rho = secp.tagged_hash('rho', bytes([i]))
            r0, sig = self.run_protocol(rho)
            self.assertTrue(secp.schnorr_verify(self.msg, self.pk, sig))
            self.assertTrue(secp.ae_host_verify(self.msg, self.pk, sig, rho, r0))

    def test_plain_signature_fails_ae_check(self):
        # A signer that ignores the protocol and picks its own nonce is caught
        rho = os.urandom(32)
        r0 = secp.ae_signer_commit(self.msg, self.sk, secp.ae_host_commit(rho))
        sig = secp.schnorr_sign(self.msg, self.sk, os.urandom(32))
        self.assertTrue(secp.schnorr_verify(self.msg, self.pk, sig))
        self.assertFalse(secp.ae_host_verify(self.msg, self.pk, sig, rho, r0))

    def test_wrong_entropy_or_commitment(self):
        rho = os.urandom(32)
        r0, sig = self.run_protocol(rho)
        self.assertFalse(secp.ae_host_verify(self.msg, self.pk, sig, os.urandom(32), r0))
        other_r0 = secp.ae_signer_commit(self.msg, self.sk, secp.ae_host_commit(os.urandom(32)))
        self.assertFalse(secp.ae_host_verify(self.msg, self.pk, sig, rho, other_r0))
        self.assertFalse(secp.ae_host_verify(self.msg, self.pk, sig, rho, b'\x02' + b'\x00' * 32))
        self.assertFalse(secp.ae_host_verify(self.msg, self.pk, sig, rho, b'\x05' + r0[1:]))

    def test_deterministic(self):
        rho = secp.tagged_hash('rho', b'fixed')
        self.assertEqual(self.run_protocol(rho), self.run_protocol(rho))


class AntiExfilVectors(unittest.TestCase):
    """Vectors from the Avila Labs anti-exfil standard (BIP340 part), produced
    with the secp256k1 PR #1140 implementation."""

    def setUp(self):
        import json
        with open(os.path.join(HERE, 'vectors', 'anti_exfil.json')) as f:
            self.v = json.load(f)['bip340']

    def test_valid(self):
        self.assertGreater(len(self.v['valid']), 5)
        for c in self.v['valid']:
            sk, m, rho = (bytes.fromhex(c[k]) for k in ('sk', 'm', 'rho'))
            with self.subTest(id=c['id']):
                self.assertEqual(secp.xonly_pubkey(sk).hex(), c['pk'])
                self.assertEqual(secp.ae_host_commit(rho).hex(), c['hc'])
                self.assertEqual(secp.ae_signer_commit(m, sk, bytes.fromhex(c['hc'])).hex(), c['R0_bytes'])
                self.assertEqual(secp.ae_sign(m, sk, rho).hex(), c['sig'])
                self.assertTrue(secp.ae_host_verify(m, bytes.fromhex(c['pk']), bytes.fromhex(c['sig']), rho,
                                                    bytes.fromhex(c['R0_bytes'])))

    def test_reject(self):
        self.assertGreater(len(self.v['reject']), 3)
        for c in self.v['reject']:
            with self.subTest(id=c['id']):
                ok = secp.ae_host_verify(bytes.fromhex(c['m']), bytes.fromhex(c['pk']), bytes.fromhex(c['sig']),
                                         bytes.fromhex(c['rho']), bytes.fromhex(c['R0_bytes']))
                self.assertFalse(ok)


class Bip32(unittest.TestCase):
    def test_bip32_vector1(self):
        # BIP32 test vector 1 (values decoded from bip-0032.mediawiki), standard "Bitcoin seed" key
        seed = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        k, c = master_key(seed, b'Bitcoin seed')
        self.assertEqual(k.to_bytes(32, 'big').hex(), 'e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35')
        self.assertEqual(c.hex(), '873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508')
        self.assertEqual(derive(seed, [HARDENED], b'Bitcoin seed').hex(),
                         'edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea')
        self.assertEqual(derive(seed, [HARDENED, 1], b'Bitcoin seed').hex(),
                         '3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368')

    def test_bip39_vector(self):
        # BIP39 vector: 'abandon' x11 + 'about', passphrase TREZOR
        seed = bip39_seed('abandon ' * 11 + 'about', 'TREZOR')
        self.assertEqual(seed.hex(), 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553'
                                     '1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04')

    def test_context_keys_are_separate(self):
        seed = bip39_seed('abandon ' * 11 + 'about')
        a = context_pubkey(seed, 'bank.example')
        self.assertNotEqual(a, context_pubkey(seed, 'bank.example', 1))
        self.assertNotEqual(a, context_pubkey(seed, 'bank.examplf'))
        # never the Bitcoin tree: same path under "Bitcoin seed" gives another key
        self.assertNotEqual(a, secp.xonly_pubkey(derive(seed, context_path('bank.example'), b'Bitcoin seed')))
        self.assertTrue(all(i >= HARDENED for i in context_path('x')))


if __name__ == '__main__':
    unittest.main()
