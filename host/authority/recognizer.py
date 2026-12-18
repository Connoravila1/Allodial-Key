"""The reference recognizer.  See docs/PROTOCOL.md.

Verifies everything from its own record and stores public data only.  Each
request takes the JSON body (a dict) and returns {'ok': True, ...} or
{'ok': False, 'error': reason}; malformed input is refused, never raised.
"""

import json
import os
import threading
import time

from . import protocol as P
from .keys import INDEX_MAX, SLOTS_MAX, key_set, replace_hash
from .message import context_valid, message_hash, verify, verify_owner
from .secp import is_xonly_pubkey
from . import hashsig

CHALLENGES_MAX = 10000
SEQUENCE_MAX = 2**63 - 1
BODY_FIELDS = {
    'signup': ('keys', 'threshold', 'everyday', 'generation', 'challenge', 'sigs'),
    'signin': ('account', 'challenge', 'sig'),
    'replace': ('account', 'generation', 'everyday', 'sigs'),
    'contact': ('account', 'address', 'sequence', 'sigs'),
    'chain': ('account', 'generation', 'series', 'anchor', 'length', 'sigs'),
    'swap': ('account', 'slot', 'curve', 'hash', 'sequence', 'sigs'),
    'signin-chain': ('account', 'value'),
}


class Refuse(Exception):
    pass


def _refuse(reason: str):
    return {'ok': False, 'error': reason}


class Recognizer:
    def __init__(self, context: str, store_path: str = None, cutoff=None, now=time.time):
        if not context_valid(context):
            raise ValueError('invalid context')
        self.context = context
        self.store_path = store_path
        self.cutoff = cutoff
        self.now = now
        self.accounts = {}      # account id (the sign-up key set, hex) -> record (public data only)
        self.challenges = {}    # challenge hex -> time issued (not persisted)
        self.lock = threading.RLock()
        if store_path and os.path.exists(store_path):
            self._load()

    # -- persistence -------------------------------------------------------------

    def _load(self):
        with open(self.store_path) as f:
            d = json.load(f)
        if d.get('context') != self.context:
            raise ValueError('store belongs to another context')
        self.accounts = d['accounts']

    def _save(self):
        if not self.store_path:
            return
        tmp = f'{self.store_path}.tmp{os.getpid()}'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump({'context': self.context, 'accounts': self.accounts}, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.store_path)

    # -- helpers ---------------------------------------------------------------

    def _curve_trusted(self) -> bool:
        return self.cutoff is None or self.now() < self.cutoff

    def _issue(self) -> str:
        t = self.now()
        for c in [c for c, t0 in self.challenges.items() if t - t0 > P.CHALLENGE_TTL]:
            del self.challenges[c]
        while len(self.challenges) >= CHALLENGES_MAX:
            del self.challenges[next(iter(self.challenges))]
        c = os.urandom(P.CHALLENGE_LEN).hex()
        self.challenges[c] = t
        return c

    def _consume(self, body) -> bytes:
        c = P.hex_field(body.get('challenge'), P.CHALLENGE_LEN, 'challenge')
        t = self.challenges.pop(c.hex(), None)   # single use, whatever happens next
        if t is None:
            raise Refuse('unknown challenge')
        if self.now() - t > P.CHALLENGE_TTL:
            raise Refuse('challenge expired')
        return c

    def _account(self, body) -> tuple:
        account = P.hex_field(body.get('account'), 32, 'account')
        acct = self.accounts.get(account.hex())
        if acct is None:
            raise Refuse('unknown account')
        return account, acct

    @staticmethod
    def _key_pair(curve, hash_pk) -> tuple:
        """(curve key, hash-based key) as bytes, from hex."""
        return P.hex_field(curve, 32, 'curve key'), P.hex_field(hash_pk, hashsig.PK_LEN, 'hash key')

    def _owner_sigs(self, acct, body, h: bytes):
        """Check the owner signatures in body['sigs'] over the hash h: from exactly m different slots, the
        account's threshold, each with both its signatures, by the key pair the slot holds now."""
        keys = acct['keys']
        sigs = body.get('sigs')
        need = acct['threshold']
        if not isinstance(sigs, list) or len(sigs) != need:
            raise Refuse(f'needs signatures from {need} slot' + ('s' if need > 1 else ''))
        seen, parsed = set(), []
        for item in sigs:
            if not isinstance(item, dict):
                raise Refuse('bad signature')
            slot = item.get('slot')
            if not isinstance(slot, int) or isinstance(slot, bool):
                raise Refuse('bad slot')
            if not 1 <= slot <= len(keys):
                raise Refuse('unknown slot')
            if slot in seen:
                raise Refuse('duplicate slot')
            seen.add(slot)
            parsed.append((slot, P.hex_field(item.get('sig'), 64, 'signature'),
                           P.hex_field(item.get('hash_sig'), hashsig.SIG_LEN, 'hash signature')))
        for slot, sig, hsig in parsed:
            curve, hash_pk = self._key_pair(keys[slot - 1]['curve'], keys[slot - 1]['hash'])
            if not verify_owner(curve, hash_pk, h, sig, hsig):
                raise Refuse('bad owner signature')
        return parsed

    def _owner_message(self, acct, body, statement: str):
        return self._owner_sigs(acct, body, message_hash(self.context, statement))

    def _run(self, name: str, fn, body):
        try:
            if not isinstance(body, dict):
                raise Refuse('malformed request')
            with self.lock:
                return fn(body)
        except Refuse as e:
            return _refuse(str(e))
        except P.ProtocolError as e:
            return _refuse(str(e))
        except Exception:
            return _refuse('malformed request')

    # -- requests (section 8) ----------------------------------------------------

    def info(self) -> dict:
        with self.lock:
            return {'context': self.context, 'challenge': self._issue(), 'cutoff': self.cutoff}

    def signup(self, body):
        return self._run('signup', self._signup, body)

    def _signup(self, body):
        raw = body.get('keys')
        if not isinstance(raw, list) or not 1 <= len(raw) <= SLOTS_MAX or not all(isinstance(k, dict) for k in raw):
            raise Refuse(f'1 to {SLOTS_MAX} key pairs')
        pairs = [self._key_pair(k.get('curve'), k.get('hash')) for k in raw]
        threshold = P.int_field(body.get('threshold'), 1, len(pairs), 'threshold')
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        generation = P.int_field(body.get('generation'), 0, P.SIGNUP_GENERATION_MAX, 'generation')
        challenge = self._consume(body)
        account = key_set(pairs, threshold)
        if account.hex() in self.accounts:
            raise Refuse('account exists')
        if not (all(is_xonly_pubkey(c) for c, _ in pairs) and is_xonly_pubkey(everyday)):
            raise Refuse('bad key')
        if len({c for c, _ in pairs}) != len(pairs) or len({h for _, h in pairs}) != len(pairs):
            raise Refuse('the slots must hold different keys')
        statement = P.signup_statement(account, everyday, generation, challenge)
        acct = {'keys': [{'curve': c.hex(), 'hash': h.hex()} for c, h in pairs], 'threshold': threshold}
        sigs = self._owner_message(acct, body, statement)
        self.accounts[account.hex()] = {
            'keys': acct['keys'], 'threshold': threshold, 'swap_sequence': 0, 'everyday': everyday.hex(), 'generation': generation,
            'contact': None, 'sequence': 0, 'chain': None,
            'signup': {'statement': statement, 'sigs': [{'slot': n, 'sig': g.hex(), 'hash_sig': hs.hex()}
                                                         for n, g, hs in sigs]}}
        self._save()
        return {'ok': True, 'account': account.hex()}

    def signin(self, body):
        return self._run('signin', self._signin, body)

    def _signin(self, body):
        account, acct = self._account(body)
        sig = P.hex_field(body.get('sig'), 64, 'signature')
        challenge = self._consume(body)
        if not self._curve_trusted():
            raise Refuse('curve signatures are no longer accepted')
        if not verify(bytes.fromhex(acct['everyday']), self.context, P.signin_statement(challenge), sig):
            raise Refuse('bad signature')
        return {'ok': True}

    def replace(self, body):
        return self._run('replace', self._replace, body)

    def _replace(self, body):
        account, acct = self._account(body)
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        if generation <= acct['generation']:
            raise Refuse('generation must grow')
        if generation > acct['generation'] + P.REPLACE_STEP:
            raise Refuse(f'generation must grow by at most {P.REPLACE_STEP}')
        if not is_xonly_pubkey(everyday):
            raise Refuse('bad key')
        self._owner_sigs(acct, body, replace_hash(self.context, generation, everyday))
        acct['everyday'], acct['generation'] = everyday.hex(), generation   # the chain, bound to the old one, ends
        self._save()
        return {'ok': True}

    def contact(self, body):
        return self._run('contact', self._contact, body)

    def _contact(self, body):
        account, acct = self._account(body)
        address = body.get('address')
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        if sequence <= acct['sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['sequence'] + P.COUNTER_STEP:
            raise Refuse(f'sequence must grow by at most {P.COUNTER_STEP}')
        self._owner_message(acct, body, P.contact_statement(address, sequence))
        acct['contact'] = None if address == P.NO_CONTACT else address
        acct['sequence'] = sequence
        self._save()
        return {'ok': True}

    def chain(self, body):
        return self._run('chain', self._chain, body)

    def _chain(self, body):
        account, acct = self._account(body)
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        series = P.int_field(body.get('series'), 0, SEQUENCE_MAX, 'series')
        anchor = P.hex_field(body.get('anchor'), 32, 'anchor')
        length = P.int_field(body.get('length'), 1, P.CHAIN_LENGTH_MAX, 'length')
        if generation != acct['generation']:
            raise Refuse('not the current generation')
        stored = acct['chain']['series'] if acct['chain'] else 0
        if series <= stored:
            raise Refuse('series must grow')
        if series > stored + P.COUNTER_STEP:
            raise Refuse(f'series must grow by at most {P.COUNTER_STEP}')
        self._owner_message(acct, body, P.chain_statement(generation, series, anchor, length))
        acct['chain'] = {'generation': generation, 'series': series, 'value': anchor.hex(), 'position': length}
        self._save()
        return {'ok': True}

    def swap(self, body):
        return self._run('swap', self._swap, body)

    def _swap(self, body):
        account, acct = self._account(body)
        slot = P.int_field(body.get('slot'), 1, len(acct['keys']), 'slot')
        curve, hash_pk = self._key_pair(body.get('curve'), body.get('hash'))
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        if sequence <= acct['swap_sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['swap_sequence'] + P.SWAP_STEP:
            raise Refuse(f'sequence must grow by at most {P.SWAP_STEP}')
        if not is_xonly_pubkey(curve):
            raise Refuse('bad key')
        others = [k for i, k in enumerate(acct['keys']) if i != slot - 1]
        if any(k['curve'] == curve.hex() or k['hash'] == hash_pk.hex() for k in others):
            raise Refuse('another slot already holds that key')
        statement = P.swap_statement(slot, curve, hash_pk, sequence)
        self._owner_message(acct, body, statement)     # any m current slots, the replaced one too
        acct['keys'][slot - 1] = {'curve': curve.hex(), 'hash': hash_pk.hex()}
        acct['swap_sequence'] = sequence
        self._save()
        return {'ok': True}

    def signin_chain(self, body):
        return self._run('signin-chain', self._signin_chain, body)

    def _signin_chain(self, body):
        account, acct = self._account(body)
        value = P.hex_field(body.get('value'), 32, 'value')
        ch = acct['chain']
        if ch is None:
            raise Refuse('no chain')
        if ch['generation'] != acct['generation']:
            raise Refuse('chain ended by a replacement')
        if ch['position'] < 1:
            raise Refuse('chain used up')
        if not P.chain_accepts(bytes.fromhex(ch['value']), ch['position'], value):
            raise Refuse('wrong value')
        ch['value'], ch['position'] = value.hex(), ch['position'] - 1
        self._save()
        return {'ok': True, 'position': ch['position']}

    def find(self, body):
        return self._run('find', self._find, body)

    def _find(self, body):
        """Every account that holds this curve key in a slot now: its public record, for a holder whose computer
        is gone (docs/PROTOCOL.md section 5).  No signature is asked: the key is public.  The contact address and
        the signatures are left out."""
        curve = P.hex_field(body.get('curve'), 32, 'curve key').hex()
        found = []
        for account, a in self.accounts.items():
            if any(k['curve'] == curve for k in a['keys']):
                ch = a['chain']
                found.append({'account': account, 'threshold': a['threshold'], 'keys': [dict(k) for k in a['keys']],
                              'generation': a['generation'], 'everyday': a['everyday'], 'sequence': a['sequence'],
                              'swap_sequence': a['swap_sequence'],
                              'chain': ch and {'generation': ch['generation'], 'series': ch['series'],
                                               'position': ch['position']}})
        return {'ok': True, 'accounts': found}

    def handle(self, name: str, body):
        """Dispatch by request name (the transport's path)."""
        if name == 'signin-chain':
            return self.signin_chain(body)
        if name in P.REQUESTS:
            return getattr(self, name)(body)
        return _refuse('unknown request')
