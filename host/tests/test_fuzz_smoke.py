"""Five seconds of each fuzz target with a fixed seed (the harness is tests/fuzz/fuzz_authority.py;
run that for long sessions).  Also the regression cases for what it found."""
import unittest

from authority import hashsig as hs
from authority import message as M
from authority import protocol as P
from tests.fuzz import fuzz_authority as F


class Smoke(unittest.TestCase):
    def target(self, name):
        stats, fnd = F.run(name, 5, 1)
        self.assertEqual(fnd.items[:3], [], name)
        return stats

    def test_recognizer(self):
        self.assertGreater(self.target('recognizer')['recognizer']['attempts'], 0)

    def test_protocol(self):
        self.assertGreater(self.target('protocol')['protocol']['valid_statements'], 0)

    def test_hashsig(self):
        self.assertGreater(self.target('hashsig')['hashsig']['checks'], 0)

    def test_message(self):
        self.assertGreater(self.target('message')['message']['checks'], 0)


class Regressions(unittest.TestCase):
    """Wrong argument types used to escape as AttributeError/TypeError instead of the documented answer."""

    def test_builders_refuse_wrong_types_with_protocol_error(self):
        for call in (lambda: P.signin_statement(5), lambda: P.signin_statement('00' * 16),
                     lambda: P.chain_statement(0, 1, None, 1), lambda: P.signup_statement('ab', bytes(32), 0, bytes(16)),
                     lambda: P.chain_seed({}, 1), lambda: P.chain_step(None, bytes(32)),
                     lambda: P.chain_step(2**32, bytes(32)), lambda: P.chain_value(bytes(32), -1),
                     lambda: P.chain_anchor(None, 1)):
            self.assertRaises(P.ProtocolError, call)

    def test_chain_accepts_wrong_types_is_false(self):
        for args in ((b'', 'x', None), (bytes(32), 2**40, bytes(32)), (bytes(32), True, bytes(32)), (bytes(32), 1, b'')):
            self.assertIs(P.chain_accepts(*args), False)

    def test_verifiers_return_false_on_wrong_types(self):
        pk, sig = bytes(32), bytes(64)
        self.assertIs(M.verify(pk, 'a', 'b', True), False)
        self.assertIs(M.verify(None, 'a', 'b', sig), False)
        self.assertIs(M.verify_replace(pk, None, 0, pk, sig), False)
        self.assertIs(M.verify_replace(pk, 'a', 0, 'x', sig), False)
        self.assertIs(M.verify_owner(pk, pk, bytes(32), sig, None), False)
        self.assertIs(M.verify_owner_replace(pk, pk, 'a', 0, None, sig, sig), False)
        self.assertIs(hs.verify('x' * 32, b'', bytes(hs.SIG_LEN)), False)
        self.assertIs(hs.verify(bytes(32), None, bytes(hs.SIG_LEN)), False)


if __name__ == '__main__':
    unittest.main()
