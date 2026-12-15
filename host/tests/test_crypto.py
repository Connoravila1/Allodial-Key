import csv
import os
import random
import unittest

from authority import secp
from authority import keys as K
from authority.keys import bip39_seed, derive, master_key, HARDENED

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
    SEED1 = bytes.fromhex('000102030405060708090a0b0c0d0e0f')

    def test_bip32_vector1(self):
        # BIP32 test vector 1 (bip-0032.mediawiki)
        k, c = master_key(self.SEED1)
        self.assertEqual(k.to_bytes(32, 'big').hex(), 'e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35')
        self.assertEqual(c.hex(), '873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508')
        self.assertEqual(derive(self.SEED1, [HARDENED])[0].to_bytes(32, 'big').hex(),
                         'edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea')
        self.assertEqual(derive(self.SEED1, [HARDENED, 1])[0].to_bytes(32, 'big').hex(),
                         '3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368')

    def test_bip32_vector1_public(self):
        # m/0' public key, then m/0'/1 by public derivation alone
        k, c = derive(self.SEED1, [HARDENED])
        p = secp.point_mul(secp.G, k)
        self.assertEqual(secp.ser_compressed(p).hex(),
                         '035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56')
        p1, c1 = K.ckd_pub(p, c, 1)
        self.assertEqual(secp.ser_compressed(p1).hex(),
                         '03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c')
        self.assertEqual(c1, derive(self.SEED1, [HARDENED, 1])[1])

    def test_bip39_vector(self):
        # BIP39 vector: 'abandon' x11 + 'about', passphrase TREZOR
        seed = bip39_seed('abandon ' * 11 + 'about', 'TREZOR')
        self.assertEqual(seed.hex(), 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553'
                                     '1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04')


class Tree(unittest.TestCase):
    SEED = bip39_seed('abandon ' * 11 + 'about')

    def test_paths(self):
        P = 75698983 | HARDENED
        self.assertEqual(K.owner_branch_path(3), [P, 3 | HARDENED, HARDENED])
        self.assertEqual(K.everyday_branch_path(3, 9), [P, 3 | HARDENED, 1 | HARDENED, 9 | HARDENED])
        words = K.context_words('bank.example')
        self.assertTrue(all(0 <= w < HARDENED for w in words))
        self.assertEqual(K.owner_path(0, 'bank.example')[3:], words)
        self.assertEqual(K.everyday_subpath('bank.example'), [w | HARDENED for w in words])
        for bad in (-1, 2**31, True, 1.0):
            with self.assertRaises(ValueError):
                K.owner_branch_path(bad)
            with self.assertRaises(ValueError):
                K.everyday_branch_path(0, bad)

    def test_watchonly_gives_owner_keys(self):
        r = random.Random(2)
        for w in (0, 1, 2**31 - 1):
            cc, pk = K.watchonly_key(self.SEED, w)
            for _ in range(10):
                ctx = ''.join(r.choice('abc.-:/@09') for _ in range(r.randint(1, 64)))
                self.assertEqual(K.owner_pubkey_from_watchonly(cc, pk, ctx), K.owner_pubkey(self.SEED, w, ctx))

    def test_keys_are_separate(self):
        s = self.SEED
        a = K.owner_pubkey(s, 0, 'bank.example')
        others = [K.owner_pubkey(s, 1, 'bank.example'), K.owner_pubkey(s, 0, 'bank.examplf'),
                  K.everyday_pubkey(s, 0, 0, 'bank.example'), K.everyday_pubkey(s, 0, 1, 'bank.example')]
        self.assertEqual(len({a, *others}), 5)
        # the Bitcoin tree at the same indexes without our purpose gives another key
        self.assertNotEqual(a, secp.xonly_pubkey(derive(s, K.owner_path(0, 'bank.example')[1:])[0].to_bytes(32, 'big')))

    def test_why_owner_keys_never_leave(self):
        """BIP32: a non-hardened child's private key plus the parent's
        watch-only key gives the parent's private key.  So the device never
        exports an owner private key, and everyday keys are hardened."""
        cc, pk = K.watchonly_key(self.SEED, 0)
        words = K.context_words('bank.example')
        child = int.from_bytes(K.derive(self.SEED, K.owner_branch_path(0) + words[:1])[0].to_bytes(32, 'big'), 'big')
        il = int.from_bytes(secp.hmac_sha512(cc, pk + words[0].to_bytes(4, 'big'))[:32], 'big')
        parent = (child - il) % secp.N
        self.assertEqual(parent, K.derive(self.SEED, K.owner_branch_path(0))[0])  # whole owner branch recovered
        # with a hardened step the same arithmetic gives nothing
        bcc, bk = K.everyday_branch(self.SEED, 0, 0)
        hchild = K.derive(self.SEED, K.everyday_branch_path(0, 0) + [words[0] | HARDENED])[0]
        bpub = secp.ser_compressed(secp.point_mul(secp.G, int.from_bytes(bk, 'big')))
        il2 = int.from_bytes(secp.hmac_sha512(bcc, bpub + (words[0] | HARDENED).to_bytes(4, 'big'))[:32], 'big')
        self.assertNotEqual((hchild - il2) % secp.N, int.from_bytes(bk, 'big'))

    def test_replace_hash_unambiguous(self):
        pk = K.owner_pubkey(self.SEED, 0, 'a')
        h = K.replace_hash('ab', 1, pk)
        self.assertNotEqual(h, K.replace_hash('ab', 2, pk))
        self.assertNotEqual(h, K.replace_hash('a', 1, pk))
        for bad in [('', 1, pk), ('x' * 65, 1, pk), ('a', -1, pk), ('a', 2**31, pk), ('a', 1, pk[:31])]:
            with self.assertRaises(ValueError):
                K.replace_hash(*bad)


if __name__ == '__main__':
    unittest.main()
