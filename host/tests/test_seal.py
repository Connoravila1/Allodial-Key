"""Seal chain on a private regtest node: updates are found and applied,
forged or mismatched records freeze the verifier, and nobody without the
seal key can extend the chain.

Needs bitcoind; set BITCOIND_DIR (default ~/.local/opt/bitcoin-core-31.1/bin).
Runs its own node on ports 18943/18944 in a temporary directory.
"""

import os
import shutil
import tempfile
import unittest

from authority import cbor
from authority.agent import SoftwareKey
from authority.keys import bip39_seed, context_pubkey, context_seckey
from authority.seal import (Chain, Owner, Record, Regtest, SealError, SealState, context_hash, output_key,
                            p2tr_script, spend_seal)
from authority.statement import Grant, Intent, statement_id
from authority.verify import Rejected, Verifier

BINDIR = os.environ.get('BITCOIND_DIR', os.path.expanduser('~/.local/opt/bitcoin-core-31.1/bin'))
SEED = bip39_seed('abandon ' * 11 + 'about')
CTX = 'bank.example'


def seal_sk(n):
    return context_seckey(SEED, '@seal', n)


class SealChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(os.path.join(BINDIR, 'bitcoind')):
            raise unittest.SkipTest('no bitcoind')
        cls.dir = tempfile.mkdtemp(prefix='seal-regtest-')
        cls.node = Regtest(BINDIR, cls.dir)
        cls.node.rpc('createwallet', ['w'])
        cls.addr = cls.node.rpc('getnewaddress', [], wallet='w')
        cls.node.rpc('generatetoaddress', [101, cls.addr])
        cls.chain = Chain(cls.node.rpc)

    @classmethod
    def tearDownClass(cls):
        cls.node.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def mine(self, n=1):
        self.node.rpc('generatetoaddress', [n, self.addr])

    def fund(self, owner):
        txid = self.node.rpc('sendtoaddress', [owner.seal_address(), 0.0001], wallet='w')
        tx = self.node.rpc('getrawtransaction', [txid, True])  # from the mempool, before mining
        self.mine()
        want = p2tr_script(output_key(owner.records[-1].seal_key, owner.records[-1].id)).hex()
        vout = next(o['n'] for o in tx['vout'] if o['scriptPubKey']['hex'] == want)
        owner.outpoints.append((txid, vout, 10000))
        return txid, vout

    def publish(self, owner, tx):
        txid = self.node.rpc('sendrawtransaction', [tx.hex()])
        self.mine()
        owner.outpoints.append((txid, 0, owner.outpoints[-1][2] - 500))
        return txid

    def new_owner(self):
        o = Owner(seal_sk)
        o.genesis()
        txid, vout = self.fund(o)
        st = SealState(record=o.records[0], outpoint=(txid, vout), height=self.node.rpc('getblockcount'))
        return o, st

    def records_of(self, owner):
        by_prev = {r.prev: r.encode() for r in owner.records if r.prev is not None}
        return lambda rid: by_prev.get(rid)

    def test_revocation_travels_through_bitcoin(self):
        owner, st = self.new_owner()
        v = Verifier(CTX)
        v.enrol(context_pubkey(SEED, CTX))

        agent = SoftwareKey()
        g = Grant(context=CTX, delegate=agent.pubkey, name='agent', actions=['pay'], expires=2_000_000_000)
        gdata = g.encode()
        gsig = SoftwareKey(context_seckey(SEED, CTX)).sign(gdata)
        idata = Intent(context=CTX, action='pay', fields=[('amount', '1')]).encode()
        isig = agent.sign(idata)
        v.verify(idata, isig, [(gdata, gsig)], now=1_900_000_000, consume=False)

        # Nothing published yet: nothing changes
        self.assertEqual(st.follow(self.chain, self.records_of(owner)), 0)

        # Revoke the grant through the seal
        rec, tx = owner.update(revoked=[statement_id(gdata)])
        self.publish(owner, tx)
        self.assertEqual(st.follow(self.chain, self.records_of(owner)), 1)
        self.assertIsNone(st.frozen)
        self.assertIn(statement_id(gdata), st.revoked)
        v.seal = st  # the verifier now follows the seal chain itself
        with self.assertRaises(Rejected) as cm:
            v.verify(idata, isig, [(gdata, gsig)], now=1_900_000_000)
        self.assertIn('revoked', str(cm.exception))

        # A second update: rotate the bank key to index 1
        new_pk = context_pubkey(SEED, CTX, 1)
        rec2, tx2 = owner.update(rotations=[(context_hash(CTX), 1, new_pk)])
        self.publish(owner, tx2)
        self.assertEqual(st.follow(self.chain, self.records_of(owner)), 1)
        self.assertEqual(st.rotations[context_hash(CTX)], (1, new_pk))
        self.assertEqual(st.record.seq, 2)

        # The old bank key no longer works; the new one does
        old = Intent(context=CTX, action='pay', fields=[('amount', '2')]).encode()
        with self.assertRaises(Rejected) as cm:
            v.verify(old, SoftwareKey(context_seckey(SEED, CTX)).sign(old), now=1_900_000_000)
        self.assertIn('revoked', str(cm.exception))
        new = Intent(context=CTX, action='pay', fields=[('amount', '3')], key_index=1).encode()
        self.assertEqual(v.verify(new, SoftwareKey(context_seckey(SEED, CTX, 1)).sign(new),
                                  now=1_900_000_000).root_index, 1)

        # A frozen chain stops everything
        st.frozen = 'test'
        fresh = Intent(context=CTX, action='pay', fields=[('amount', '4')], key_index=1).encode()
        with self.assertRaises(Rejected) as cm:
            v.verify(fresh, SoftwareKey(context_seckey(SEED, CTX, 1)).sign(fresh), now=1_900_000_000)
        self.assertIn('frozen', str(cm.exception))

    def test_forged_record_freezes(self):
        owner, st = self.new_owner()
        real, tx = owner.update(revoked=[b'\x01' * 32])
        self.publish(owner, tx)
        # Someone hands the verifier a different record for the same spend
        fake = Record(seq=1, seal_key=real.seal_key, prev=real.prev, revoked=[])
        st.follow(self.chain, lambda rid: fake.encode())
        self.assertEqual(st.frozen, 'record does not match the seal spend')

    def test_missing_record_freezes(self):
        owner, st = self.new_owner()
        _, tx = owner.update(revoked=[b'\x02' * 32])
        self.publish(owner, tx)
        st.follow(self.chain, lambda rid: None)
        self.assertEqual(st.frozen, 'seal spent but no record supplied')

    def test_only_seal_key_can_spend(self):
        owner, st = self.new_owner()
        cur = owner.records[-1]
        txid, vout, value = owner.outpoints[-1]
        thief = SoftwareKey()
        nxt = Record(seq=1, seal_key=thief.pubkey, prev=cur.id, revoked=[b'\x03' * 32])
        # The thief cannot even build a valid signature for the seal output
        with self.assertRaises(SealError):
            spend_seal(txid, vout, value, p2tr_script(output_key(cur.seal_key, cur.id)), thief.seckey, cur.id,
                       [(value - 500, p2tr_script(output_key(nxt.seal_key, nxt.id)))])
        # A seal key that signs for a different commitment fails consensus
        bad = spend_seal(txid, vout, value, p2tr_script(output_key(thief.pubkey, cur.id)), thief.seckey, cur.id,
                         [(value - 500, p2tr_script(output_key(nxt.seal_key, nxt.id)))])
        with self.assertRaises(SealError):
            self.node.rpc('sendrawtransaction', [bad.hex()])
        self.assertTrue(self.chain.unspent(txid, vout))

    def test_seal_spends_once(self):
        owner, st = self.new_owner()
        a, tx_a = owner.update(revoked=[b'\x04' * 32])
        owner.records.pop()  # build a competing history from the same seal
        b, tx_b = owner.update(revoked=[b'\x05' * 32])
        self.node.rpc('sendrawtransaction', [tx_a.hex()])
        with self.assertRaises(SealError):
            self.node.rpc('sendrawtransaction', [tx_b.hex()])  # conflicts: only one history can exist
        self.mine()
        st.follow(self.chain, lambda rid: a.encode() if rid == a.prev else None)
        self.assertIsNone(st.frozen)
        self.assertIn(b'\x04' * 32, st.revoked)
        self.assertNotIn(b'\x05' * 32, st.revoked)

    def test_unknown_outpoint_freezes(self):
        owner, st = self.new_owner()
        st.outpoint = ('11' * 32, 0)  # nothing there: must not be read as "unspent, current"
        st.follow(self.chain, self.records_of(owner))
        self.assertEqual(st.frozen, 'seal is not unspent but its spend cannot be found')

    def test_unconfirmed_update_is_pending(self):
        owner, st = self.new_owner()
        _, tx = owner.update(revoked=[b'\x07' * 32])
        self.node.rpc('sendrawtransaction', [tx.hex()])
        self.assertEqual(st.follow(self.chain, self.records_of(owner)), 0)
        self.assertTrue(st.pending)
        self.assertIsNone(st.frozen)
        self.mine()
        self.assertEqual(st.follow(self.chain, self.records_of(owner)), 1)
        self.assertFalse(st.pending)

    def test_malformed_records_freeze(self):
        for bad in [lambda r: r.encode()[:-1], lambda r: r.encode() + b'\x00',
                    lambda r: cbor.encode({0: 3, 1: 1, 2: b'\xff' * 32, 3: r.prev}),  # key not on the curve
                    lambda r: cbor.encode({0: 3, 1: 1, 2: r.seal_key, 3: r.prev, 4: [b'\x01']}),
                    lambda r: cbor.encode({0: 3, 1: 1, 2: r.seal_key})]:  # no parent
            owner, st = self.new_owner()
            real, tx = owner.update(revoked=[b'\x08' * 32])
            self.publish(owner, tx)
            st.follow(self.chain, lambda rid, b=bad, r=real: b(r))
            self.assertIsNotNone(st.frozen)
            self.assertNotIn(b'\x08' * 32, st.revoked)

    def test_looks_like_ordinary_taproot(self):
        owner, st = self.new_owner()
        _, tx = owner.update(revoked=[b'\x06' * 32])
        txid = self.node.rpc('sendrawtransaction', [tx.hex()])
        dec = self.node.rpc('getrawtransaction', [txid, True])
        self.mine()
        self.assertEqual(dec['vout'][0]['scriptPubKey']['type'], 'witness_v1_taproot')
        self.assertEqual(len(dec['vin'][0]['txinwitness']), 1)  # key-path spend: one 64-byte signature
        self.assertEqual(len(bytes.fromhex(dec['vin'][0]['txinwitness'][0])), 64)


if __name__ == '__main__':
    unittest.main()
