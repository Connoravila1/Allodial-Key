"""The hash-based signature: reference properties, a fixed vector, and the
firmware's C code (built by tests/c/build.sh) matching the reference byte
for byte."""
import os
import random
import subprocess
import unittest

from authority import hashsig as hs

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, '..', 'build', 'hashsig_cli')

KEY0 = bytes(range(32))
PK0 = bytes.fromhex('79ac0fec6e4526f069e8ed744f003667f9a607d50a1a0fc24264828268700dce')


class Reference(unittest.TestCase):

    def test_fixed_key(self):
        self.assertEqual(hs.Key(KEY0).public, PK0)

    def test_sign_verify_and_reject(self):
        k = hs.Key(KEY0)
        msg = b'\x01' * 32
        sig = hs.sign(k, msg, bytes(16))
        self.assertEqual(len(sig), hs.SIG_LEN)
        self.assertTrue(hs.verify(k.public, msg, sig))
        self.assertFalse(hs.verify(k.public, msg[:-1] + b'\x02', sig))
        self.assertFalse(hs.verify(hs.Key(bytes(32)).public, msg, sig))
        self.assertFalse(hs.verify(k.public, msg, sig[:-1]))
        self.assertFalse(hs.verify(k.public, msg, sig + b'\x00'))
        for pos in (0, 15, 16, 500, 5000, hs.SIG_LEN - 1):
            bad = bytearray(sig)
            bad[pos] ^= 1
            self.assertFalse(hs.verify(k.public, msg, bytes(bad)), pos)

    def test_deterministic_given_randomizer(self):
        k = hs.Key(KEY0)
        self.assertEqual(hs.sign(k, b'm', bytes(16)), hs.sign(k, b'm', bytes(16)))
        self.assertNotEqual(hs.sign(k, b'm', bytes(16)), hs.sign(k, b'm', b'\x01' + bytes(15)))

    def test_randomizer_needs_both_parts(self):
        k = hs.Key(KEY0)
        rdev = hs.device_part(k, b'm', bytes(32))
        self.assertNotEqual(rdev, hs.device_part(k, b'm', b'\x01' + bytes(31)))
        self.assertNotEqual(hs.randomizer(rdev, bytes(32)), hs.randomizer(rdev, b'\x01' + bytes(31)))


@unittest.skipUnless(os.path.exists(CLI), 'run tests/c/build.sh first')
class FirmwareCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.p = subprocess.Popen([CLI], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.p.stdin.close()
        cls.p.wait()

    def q(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def test_matches_reference(self):
        r = random.Random(20261215)
        for i in range(8):
            sec = KEY0 if i == 0 else r.randbytes(32)
            k = hs.Key(sec)
            msg = r.randbytes(r.choice([0, 1, 32, 200]))
            mh = msg.hex() or '-'
            self.assertEqual(self.q('key ' + sec.hex()), k.public.hex())
            hc, he = r.randbytes(32), r.randbytes(32)
            rdev = hs.device_part(k, msg, hc)
            self.assertEqual(self.q(f'rdev {sec.hex()} {mh} {hc.hex()}'), rdev.hex())
            rr = hs.randomizer(rdev, he)
            self.assertEqual(self.q(f'rand {rdev.hex()} {he.hex()}'), rr.hex())
            sig = hs.sign(k, msg, rr)
            self.assertEqual(self.q(f'sign {sec.hex()} {mh} {rr.hex()}'), sig.hex())
            self.assertEqual(self.q(f'verify {k.public.hex()} {mh} {sig.hex()}'), '1')
            bad = bytearray(sig)
            bad[r.randrange(len(sig))] ^= 1 << r.randrange(8)
            self.assertEqual(self.q(f'verify {k.public.hex()} {mh} {bytes(bad).hex()}'), '0')
            self.assertEqual(self.q(f'verify {k.public.hex()} {mh} {sig[:-1].hex()}'), '0')
            self.assertEqual(self.q(f'verify {k.public.hex()} {mh} {(sig + b"x").hex()}'), '0')


if __name__ == '__main__':
    unittest.main()
