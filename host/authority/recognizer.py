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
from .keys import INDEX_MAX
from .message import context_valid, verify, verify_owner_message, verify_owner_replace
from .secp import is_xonly_pubkey
from . import hashsig

CHALLENGES_MAX = 10000
SEQUENCE_MAX = 2**63 - 1
BODY_FIELDS = {
    'signup': ('owner', 'hash_owner', 'everyday', 'generation', 'challenge', 'sig', 'hash_sig'),
    'signin': ('owner', 'challenge', 'sig'),
    'replace': ('owner', 'generation', 'everyday', 'sig', 'hash_sig'),
    'contact': ('owner', 'address', 'sequence', 'sig', 'hash_sig'),
    'chain': ('owner', 'generation', 'series', 'anchor', 'length', 'sig', 'hash_sig'),
    'signin-chain': ('owner', 'value'),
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
        self.accounts = {}      # owner key hex -> record (public data only)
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
        owner = P.hex_field(body.get('owner'), 32, 'owner key')
        acct = self.accounts.get(owner.hex())
        if acct is None:
            raise Refuse('unknown account')
        return owner, acct

    def _owner_sig(self, body):
        return P.hex_field(body.get('sig'), 64, 'signature'), P.hex_field(body.get('hash_sig'), hashsig.SIG_LEN,
                                                                           'hash signature')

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
        owner = P.hex_field(body.get('owner'), 32, 'owner key')
        hash_owner = P.hex_field(body.get('hash_owner'), hashsig.PK_LEN, 'hash owner key')
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        generation = P.int_field(body.get('generation'), 0, P.SIGNUP_GENERATION_MAX, 'generation')
        sig, hsig = self._owner_sig(body)
        challenge = self._consume(body)
        if owner.hex() in self.accounts:
            raise Refuse('account exists')
        if not (is_xonly_pubkey(owner) and is_xonly_pubkey(everyday)):
            raise Refuse('bad key')
        statement = P.signup_statement(everyday, hash_owner, generation, challenge)
        if not verify_owner_message(owner, hash_owner, self.context, statement, sig, hsig):
            raise Refuse('bad owner signature')
        self.accounts[owner.hex()] = {
            'hash_owner': hash_owner.hex(), 'everyday': everyday.hex(), 'generation': generation,
            'contact': None, 'sequence': 0, 'chain': None,
            'signup': {'statement': statement, 'sig': sig.hex(), 'hash_sig': hsig.hex()}}
        self._save()
        return {'ok': True}

    def signin(self, body):
        return self._run('signin', self._signin, body)

    def _signin(self, body):
        owner, acct = self._account(body)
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
        owner, acct = self._account(body)
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        sig, hsig = self._owner_sig(body)
        if generation <= acct['generation']:
            raise Refuse('generation must grow')
        if generation > acct['generation'] + P.REPLACE_STEP:
            raise Refuse(f'generation must grow by at most {P.REPLACE_STEP}')
        if not is_xonly_pubkey(everyday):
            raise Refuse('bad key')
        if not verify_owner_replace(owner, bytes.fromhex(acct['hash_owner']), self.context, generation, everyday,
                                    sig, hsig):
            raise Refuse('bad owner signature')
        acct['everyday'], acct['generation'] = everyday.hex(), generation   # the chain, bound to the old one, ends
        self._save()
        return {'ok': True}

    def contact(self, body):
        return self._run('contact', self._contact, body)

    def _contact(self, body):
        owner, acct = self._account(body)
        address = body.get('address')
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        sig, hsig = self._owner_sig(body)
        if sequence <= acct['sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['sequence'] + P.COUNTER_STEP:
            raise Refuse(f'sequence must grow by at most {P.COUNTER_STEP}')
        statement = P.contact_statement(address, sequence)
        if not verify_owner_message(owner, bytes.fromhex(acct['hash_owner']), self.context, statement, sig, hsig):
            raise Refuse('bad owner signature')
        acct['contact'] = None if address == P.NO_CONTACT else address
        acct['sequence'] = sequence
        self._save()
        return {'ok': True}

    def chain(self, body):
        return self._run('chain', self._chain, body)

    def _chain(self, body):
        owner, acct = self._account(body)
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        series = P.int_field(body.get('series'), 0, SEQUENCE_MAX, 'series')
        anchor = P.hex_field(body.get('anchor'), 32, 'anchor')
        length = P.int_field(body.get('length'), 1, P.CHAIN_LENGTH_MAX, 'length')
        sig, hsig = self._owner_sig(body)
        if generation != acct['generation']:
            raise Refuse('not the current generation')
        stored = acct['chain']['series'] if acct['chain'] else 0
        if series <= stored:
            raise Refuse('series must grow')
        if series > stored + P.COUNTER_STEP:
            raise Refuse(f'series must grow by at most {P.COUNTER_STEP}')
        statement = P.chain_statement(generation, series, anchor, length)
        if not verify_owner_message(owner, bytes.fromhex(acct['hash_owner']), self.context, statement, sig, hsig):
            raise Refuse('bad owner signature')
        acct['chain'] = {'generation': generation, 'series': series, 'value': anchor.hex(), 'position': length}
        self._save()
        return {'ok': True}

    def signin_chain(self, body):
        return self._run('signin-chain', self._signin_chain, body)

    def _signin_chain(self, body):
        owner, acct = self._account(body)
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

    def handle(self, name: str, body):
        """Dispatch by request name (the transport's path)."""
        if name == 'signin-chain':
            return self.signin_chain(body)
        if name in P.REQUESTS:
            return getattr(self, name)(body)
        return _refuse('unknown request')
