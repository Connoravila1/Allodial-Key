"""Verifier: grant chains, limits, and the ways a delegate or an attacker
might try to get more authority than it was given."""

import os
import unittest

from authority.agent import Delegate, SoftwareKey
from authority.keys import bip39_seed, context_seckey
from authority.secp import N, schnorr_sign
from authority.statement import (CAVEAT_EQ, CAVEAT_MAX, CAVEAT_ONEOF, Caveat, Grant, Intent, statement_id)
from authority.verify import Rejected, Verifier

CTX = 'bank.example'
NOW = 1_800_000_000
LATER = NOW + 3600
SEED = bip39_seed('abandon ' * 11 + 'about')


class Root:
    """Stands in for the device in these tests: same derivation, software signing."""

    def __init__(self, context=CTX, index=0):
        self.sk = context_seckey(SEED, context, index)
        self.key = SoftwareKey(self.sk)

    def sign(self, data):
        return self.key.sign(data)

    def grant(self, delegate_key, actions=('pay',), caveats=(), depth=0, expires=LATER, context=CTX, index=0):
        g = Grant(context=context, delegate=delegate_key.pubkey, name='agent', actions=list(actions),
                  caveats=list(caveats), expires=expires, depth=depth, key_index=index)
        data = g.encode()
        return Delegate(key=delegate_key, chain=[(data, self.sign(data))])


def pay(amount='100', to='Acme', **kw):
    return Intent(context=kw.pop('context', CTX), action=kw.pop('action', 'pay'),
                  fields=[('amount', amount), ('to', to)], **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Root()
        self.v = Verifier(CTX)
        self.v.enrol(self.root.key.pubkey)

    def ok(self, data, sig, chain=(), **kw):
        return self.v.verify(data, sig, list(chain), now=kw.pop('now', NOW), **kw)

    def bad(self, data, sig, chain=(), msg='', **kw):
        with self.assertRaises(Rejected) as cm:
            self.v.verify(data, sig, list(chain), now=kw.pop('now', NOW), **kw)
        if msg:
            self.assertIn(msg, str(cm.exception))
        return cm.exception


class Direct(Base):
    def test_accept(self):
        d = pay().encode()
        a = self.ok(d, self.root.sign(d))
        self.assertEqual(a.intent.action, 'pay')
        self.assertEqual(a.chain, [])

    def test_replay(self):
        d = pay().encode()
        s = self.root.sign(d)
        self.ok(d, s)
        self.bad(d, s, msg='already used')

    def test_challenge(self):
        nonce = os.urandom(16)
        d = pay(nonce=nonce).encode()
        self.ok(d, self.root.sign(d), challenge=nonce)
        d2 = pay(nonce=os.urandom(16)).encode()
        self.bad(d2, self.root.sign(d2), challenge=nonce, msg='challenge')
        d3 = pay().encode()
        self.bad(d3, self.root.sign(d3), challenge=nonce, msg='challenge')

    def test_expired(self):
        d = pay(expires=NOW).encode()
        self.bad(d, self.root.sign(d), msg='expired')

    def test_wrong_context(self):
        other = Root('evil.example')
        d = pay(context='evil.example').encode()
        self.bad(d, other.sign(d), msg='another context')
        # the bank key signing an intent for another context is still refused here
        self.bad(d, self.root.sign(d), msg='another context')

    def test_other_context_key_cannot_sign_for_bank(self):
        other = Root('evil.example')
        d = pay().encode()
        self.bad(d, other.sign(d), msg='signature invalid')

    def test_wrong_index(self):
        d = pay(key_index=1).encode()
        self.bad(d, Root(index=1).sign(d), msg='no enrolled key #1')
        self.v.enrol(Root(index=1).key.pubkey, 1)
        self.ok(d, Root(index=1).sign(d))

    def test_revoked_key(self):
        d = pay().encode()
        s = self.root.sign(d)
        self.v.revoke_key(0)
        self.bad(d, s, msg='revoked')

    def test_tampered(self):
        d = pay().encode()
        s = self.root.sign(d)
        self.bad(pay(amount='1000').encode(), s, msg='signature invalid')
        bad = bytes([s[0] ^ 1]) + s[1:]
        self.bad(d, bad, msg='signature invalid')
        # s + n is the same scalar but must not verify (no malleability)
        hi = (int.from_bytes(s[32:], 'big') + N)
        if hi < 2 ** 256:
            self.bad(d, s[:32] + hi.to_bytes(32, 'big'), msg='signature invalid')

    def test_signature_for_other_statement(self):
        d1, d2 = pay().encode(), pay(to='Bob').encode()
        self.bad(d2, self.root.sign(d1), msg='signature invalid')

    def test_grant_bytes_as_intent(self):
        g = self.root.grant(SoftwareKey())
        data, sig = g.chain[0]
        self.bad(data, sig, msg='not an intent')

    def test_malformed(self):
        self.bad(b'\xa0', b'\x00' * 64, msg='bad intent')
        d = pay().encode()
        self.bad(d + b'\x00', self.root.sign(d), msg='bad intent')


class Chains(Base):
    def test_one_grant(self):
        agent = self.root.grant(SoftwareKey(), caveats=[Caveat(CAVEAT_MAX, 'amount', 400)])
        d, s = agent.sign_intent(pay('400'))
        a = self.ok(d, s, agent.chain)
        self.assertEqual(len(a.chain), 1)
        self.assertEqual(a.signer, agent.key.pubkey)

    def test_action_not_granted(self):
        agent = self.root.grant(SoftwareKey(), actions=['quote'])
        d, s = agent.sign_intent(pay())
        self.bad(d, s, agent.chain, msg="action 'pay' not allowed")

    def test_max(self):
        agent = self.root.grant(SoftwareKey(), caveats=[Caveat(CAVEAT_MAX, 'amount', 400)])
        for amount in ['0', '1', '399', '400']:
            d, s = agent.sign_intent(pay(amount))
            self.ok(d, s, agent.chain)
        # over the limit, or not a plain decimal the verifier can compare
        for amount in ['401', '1000000000000000000', '0400', '400.00', '-1', '4e2', '0x10', '+400', '400 ',
                       '40 0', '99999999999999999999', '١٠٠'.encode('ascii', 'replace').decode()]:
            with self.subTest(amount=amount):
                try:
                    d, s = agent.sign_intent(pay(amount))
                except Exception:
                    continue  # the format itself refuses it
                self.bad(d, s, agent.chain, msg='limit failed')

    def test_missing_field_fails_limit(self):
        agent = self.root.grant(SoftwareKey(), caveats=[Caveat(CAVEAT_MAX, 'amount', 400)])
        d, s = agent.sign_intent(Intent(context=CTX, action='pay', fields=[('to', 'Acme')]))
        self.bad(d, s, agent.chain, msg='limit failed')
        # case matters: "Amount" is not "amount"
        d, s = agent.sign_intent(Intent(context=CTX, action='pay', fields=[('Amount', '10')]))
        self.bad(d, s, agent.chain, msg='limit failed')

    def test_eq_and_oneof(self):
        agent = self.root.grant(SoftwareKey(), caveats=[Caveat(CAVEAT_EQ, 'to', 'Acme'),
                                                        Caveat(CAVEAT_ONEOF, 'amount', ['10', '20'])])
        d, s = agent.sign_intent(pay('10', 'Acme'))
        self.ok(d, s, agent.chain)
        d, s = agent.sign_intent(pay('10', 'acme'))
        self.bad(d, s, agent.chain, msg='limit failed')
        d, s = agent.sign_intent(pay('30', 'Acme'))
        self.bad(d, s, agent.chain, msg='limit failed')

    def test_two_levels_narrow(self):
        a = self.root.grant(SoftwareKey(), actions=['pay', 'quote'], depth=1,
                            caveats=[Caveat(CAVEAT_MAX, 'amount', 400)])
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER, [Caveat(CAVEAT_MAX, 'amount', 50)])
        d, s = b.sign_intent(pay('50'))
        self.ok(d, s, b.chain)
        d, s = b.sign_intent(pay('51'))
        self.bad(d, s, b.chain, msg='grant 2 limit failed')

    def test_child_cannot_widen_limit(self):
        a = self.root.grant(SoftwareKey(), depth=1, caveats=[Caveat(CAVEAT_MAX, 'amount', 400)])
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER, [Caveat(CAVEAT_MAX, 'amount', 10 ** 9)])
        d, s = b.sign_intent(pay('401'))
        self.bad(d, s, b.chain, msg='grant 1 limit failed')

    def test_child_cannot_add_action(self):
        a = self.root.grant(SoftwareKey(), actions=['quote'], depth=1)
        b = a.sub_grant(SoftwareKey(), 'sub', ['quote', 'pay'], LATER)
        d, s = b.sign_intent(pay())
        self.bad(d, s, b.chain, msg='not allowed by grant 1')

    def test_depth(self):
        a = self.root.grant(SoftwareKey(), depth=0)
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER)
        d, s = b.sign_intent(pay())
        self.bad(d, s, b.chain, msg='does not allow passing on')

        a = self.root.grant(SoftwareKey(), depth=1)
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER, depth=1)  # tries to keep depth
        d, s = b.sign_intent(pay())
        self.bad(d, s, b.chain, msg='widens depth')

        a = self.root.grant(SoftwareKey(), depth=2)
        b = a.sub_grant(SoftwareKey(), 'b', ['pay'], LATER, depth=1)
        c = b.sub_grant(SoftwareKey(), 'c', ['pay'], LATER)
        d, s = c.sign_intent(pay())
        self.ok(d, s, c.chain)
        e = c.sub_grant(SoftwareKey(), 'e', ['pay'], LATER)
        d, s = e.sign_intent(pay(to='E'))
        self.bad(d, s, e.chain, msg='does not allow passing on')

    def test_splice_chains(self):
        # Two separate grants from the root; a sub-grant under one is presented
        # after the other: the parent link must stop it.
        a1 = self.root.grant(SoftwareKey(), depth=1, caveats=[Caveat(CAVEAT_MAX, 'amount', 10)])
        a2 = self.root.grant(SoftwareKey(), depth=1)
        b = a2.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER)
        d, s = b.sign_intent(pay('5'))
        self.ok(d, s, b.chain, consume=False)
        spliced = [a1.chain[0], b.chain[1]]
        self.bad(d, s, spliced, msg='parent')

    def test_drop_restrictive_grant(self):
        # Delegate b tries to present its chain without the root grant
        a = self.root.grant(SoftwareKey(), depth=1, caveats=[Caveat(CAVEAT_MAX, 'amount', 10)])
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER)
        d, s = b.sign_intent(pay('1000'))
        self.bad(d, s, b.chain[1:], msg='first grant must come from the root')
        self.bad(d, s, [], msg='signature invalid')

    def test_self_signed_grant(self):
        evil = SoftwareKey()
        g = Grant(context=CTX, delegate=evil.pubkey, name='me', actions=['pay'], expires=LATER)
        data = g.encode()
        d, s = Delegate(evil, [(data, evil.sign(data))]).sign_intent(pay())
        self.bad(d, s, [(data, evil.sign(data))], msg='grant 1 signature invalid')

    def test_expired_or_revoked_grant(self):
        a = self.root.grant(SoftwareKey(), expires=NOW)
        d, s = a.sign_intent(pay())
        self.bad(d, s, a.chain, msg='grant 1 expired')

        a = self.root.grant(SoftwareKey(), depth=1)
        b = a.sub_grant(SoftwareKey(), 'sub', ['pay'], LATER)
        d, s = b.sign_intent(pay())
        self.v.revoke_grant(statement_id(a.chain[0][0]))
        self.bad(d, s, b.chain, msg='grant 1 revoked')

    def test_root_key_revoked_kills_chain(self):
        a = self.root.grant(SoftwareKey())
        d, s = a.sign_intent(pay())
        self.v.revoke_key(0)
        self.bad(d, s, a.chain, msg='revoked')

    def test_grant_from_other_context(self):
        other = Root('evil.example')
        a = other.grant(SoftwareKey(), context='evil.example')
        d, s = a.sign_intent(pay())
        self.bad(d, s, a.chain, msg='another context')

    def test_delegate_intent_with_key_index(self):
        a = self.root.grant(SoftwareKey())
        d, s = a.sign_intent(pay(key_index=3))
        self.bad(d, s, a.chain, msg='key index')

    def test_wrong_delegate_signs(self):
        a = self.root.grant(SoftwareKey())
        d = pay().encode()
        self.bad(d, SoftwareKey().sign(d), a.chain, msg='intent signature invalid')
        self.bad(d, self.root.sign(d), a.chain, msg='intent signature invalid')

    def test_intent_signature_as_grant_signature(self):
        a = self.root.grant(SoftwareKey())
        d, s = a.sign_intent(pay())
        self.bad(d, s, [(a.chain[0][0], s)], msg='grant 1 signature invalid')

    def test_root_grant_with_other_index(self):
        r1 = Root(index=1)
        self.v.enrol(r1.key.pubkey, 1)
        a = r1.grant(SoftwareKey(), index=1)
        d, s = a.sign_intent(pay())
        self.ok(d, s, a.chain)
        self.v.revoke_key(1)
        d, s = a.sign_intent(pay(to='Other'))
        self.bad(d, s, a.chain, msg='revoked')


class Signatures(unittest.TestCase):
    def test_software_key_refuses_garbage(self):
        from authority.statement import StatementError
        with self.assertRaises(StatementError):
            SoftwareKey().sign(b'not a statement')

    def test_schnorr_sign_deterministic_with_aux(self):
        k = SoftwareKey()
        m = statement_id(pay().encode())
        self.assertEqual(schnorr_sign(m, k.seckey, b'\x00' * 32), schnorr_sign(m, k.seckey, b'\x00' * 32))


if __name__ == '__main__':
    unittest.main()
