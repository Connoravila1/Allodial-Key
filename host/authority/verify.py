"""The verifier: the party that decides whether to act on a signed intent.

A verifier serves one context (for example "bank.example").  It enrols the
user's public key for that context once, then accepts an intent if it is
signed by that key directly, or by a delegate the key granted authority to,
through a chain of grants that only ever narrows:

  root key --grant 1--> delegate A --grant 2--> delegate B --signs--> intent

Every rule in every grant of the chain applies to the intent at once, so a
later grant can only add limits, never remove them.  The checks:

  * every signature verifies (BIP340) over the statement id
  * every statement is for this verifier's context
  * grant 1 is signed by an enrolled, unrevoked root key; grant i+1 names
    grant i as its parent and is signed by grant i's delegate
  * grant i allowed passing on (depth >= 1) and grant i+1's depth is smaller
  * the intent's action is listed in every grant
  * every caveat of every grant holds for the intent's fields
  * nothing has expired; no grant or key in the chain is revoked
  * if the verifier issued a challenge, the intent carries it; an intent id
    is accepted at most once
  * if the verifier follows the user's seal chain (seal.py): nothing is
    accepted while it is frozen, its revocations apply, and a key rotation
    for this context replaces the older keys
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .seal import SealState, context_hash
from .secp import schnorr_verify
from .statement import GRANT, INTENT, Grant, Intent, StatementError, parse, statement_id


class Rejected(Exception):
    pass


@dataclass
class Accepted:
    intent: Intent
    intent_id: bytes
    signer: bytes
    chain: List[Grant]
    root_index: int

    def summary(self) -> str:
        who = 'you' if not self.chain else ' -> '.join(['you'] + [g.name for g in self.chain])
        return f'{self.intent.action} by {who}'


@dataclass
class Verifier:
    context: str
    root_keys: Dict[int, bytes] = field(default_factory=dict)  # key index -> x-only key
    revoked_keys: Set[int] = field(default_factory=set)
    revoked_grants: Set[bytes] = field(default_factory=set)
    seen_intents: Set[bytes] = field(default_factory=set)
    seal: Optional[SealState] = None  # the user's seal chain, kept current by the caller (SealState.follow)

    def enrol(self, pubkey: bytes, index: int = 0):
        if len(pubkey) != 32:
            raise ValueError('bad key')
        self.root_keys[index] = pubkey

    def revoke_key(self, index: int):
        self.revoked_keys.add(index)

    def revoke_grant(self, grant_id: bytes):
        self.revoked_grants.add(grant_id)

    def _apply_seal(self):
        st = self.seal
        if st is None:
            return
        if st.frozen:
            raise Rejected(f'seal chain frozen: {st.frozen}')
        self.revoked_grants |= st.revoked
        rot = st.rotations.get(context_hash(self.context))
        if rot is not None:
            index, key = rot
            for old in list(self.root_keys):
                if old < index:
                    self.revoked_keys.add(old)
            self.root_keys[index] = key

    def _root(self, index: int) -> bytes:
        if index not in self.root_keys:
            raise Rejected(f'no enrolled key #{index}')
        if index in self.revoked_keys:
            raise Rejected(f'key #{index} revoked')
        return self.root_keys[index]

    def verify(self, intent_bytes: bytes, intent_sig: bytes, chain: List[Tuple[bytes, bytes]] = (),
               *, now: int, challenge: Optional[bytes] = None, consume: bool = True) -> Accepted:
        self._apply_seal()
        try:
            intent = parse(intent_bytes)
        except StatementError as e:
            raise Rejected(f'bad intent: {e}')
        if intent.type != INTENT:
            raise Rejected('not an intent')
        if intent.context != self.context:
            raise Rejected('intent is for another context')
        iid = statement_id(intent_bytes)
        if intent.expires is not None and now >= intent.expires:
            raise Rejected('intent expired')
        if challenge is not None and intent.nonce != challenge:
            raise Rejected('challenge mismatch')
        if iid in self.seen_intents:
            raise Rejected('intent already used')

        grants: List[Grant] = []
        signer = None
        root_index = intent.key_index
        prev_id = None
        prev = None
        for n, (gbytes, gsig) in enumerate(chain):
            try:
                g = parse(gbytes)
            except StatementError as e:
                raise Rejected(f'bad grant {n + 1}: {e}')
            if g.type != GRANT:
                raise Rejected(f'link {n + 1} is not a grant')
            if g.context != self.context:
                raise Rejected(f'grant {n + 1} is for another context')
            gid = statement_id(gbytes)
            if gid in self.revoked_grants:
                raise Rejected(f'grant {n + 1} revoked')
            if now >= g.expires:
                raise Rejected(f'grant {n + 1} expired')
            if n == 0:
                if g.parent is not None:
                    raise Rejected('first grant must come from the root key')
                root_index = g.key_index
                signer = self._root(g.key_index)
            else:
                if g.parent != prev_id:
                    raise Rejected(f'grant {n + 1} does not name grant {n} as parent')
                if g.key_index != 0:
                    raise Rejected(f'grant {n + 1} has a key index')
                if prev.depth < 1:
                    raise Rejected(f'grant {n} does not allow passing on')
                if g.depth > prev.depth - 1:
                    raise Rejected(f'grant {n + 1} widens depth')
                signer = prev.delegate
            if not schnorr_verify(gid, signer, gsig):
                raise Rejected(f'grant {n + 1} signature invalid')
            grants.append(g)
            prev, prev_id = g, gid

        if grants:
            if intent.key_index != 0:
                raise Rejected('delegated intent has a key index')
            signer = grants[-1].delegate
        else:
            signer = self._root(intent.key_index)
        if not schnorr_verify(iid, signer, intent_sig):
            raise Rejected('intent signature invalid')

        fields = intent.field_dict()
        for n, g in enumerate(grants):
            if intent.action not in g.actions:
                raise Rejected(f'action {intent.action!r} not allowed by grant {n + 1}')
            for c in g.caveats:
                if not c.allows(fields):
                    raise Rejected(f'grant {n + 1} limit failed: {c.describe()}')

        if consume:
            self.seen_intents.add(iid)
        return Accepted(intent=intent, intent_id=iid, signer=signer, chain=grants, root_index=root_index)
