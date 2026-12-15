"""Software signers: delegates such as an AI agent, a phone or a server.

A delegate holds an ordinary key in software.  It can only act within the
grant the device signed for it, and the verifier enforces that, so a
compromised delegate can do no more than its grant allows until it expires
or is revoked.
"""

import os
from dataclasses import dataclass, field
from typing import List, Tuple

from .secp import schnorr_sign, xonly_pubkey, N
from .statement import Grant, Intent, parse, statement_id


@dataclass
class SoftwareKey:
    seckey: bytes = field(default_factory=lambda: SoftwareKey._random_seckey())

    @staticmethod
    def _random_seckey() -> bytes:
        while True:
            k = os.urandom(32)
            if 0 < int.from_bytes(k, 'big') < N:
                return k

    @property
    def pubkey(self) -> bytes:
        return xonly_pubkey(self.seckey)

    def sign(self, data: bytes) -> bytes:
        parse(data)  # sign only well-formed statements
        return schnorr_sign(statement_id(data), self.seckey, os.urandom(32))


@dataclass
class Delegate:
    """A delegate with the grant chain that empowers it."""
    key: SoftwareKey
    chain: List[Tuple[bytes, bytes]]  # (grant bytes, signature), root first

    @property
    def grant(self) -> Grant:
        return parse(self.chain[-1][0])

    def sign_intent(self, intent: Intent):
        data = intent.encode()
        return data, self.key.sign(data)

    def sub_grant(self, key: SoftwareKey, name: str, actions, expires: int, caveats=(), depth: int = 0) -> 'Delegate':
        parent_bytes = self.chain[-1][0]
        g = Grant(context=self.grant.context, delegate=key.pubkey, name=name, actions=list(actions),
                  expires=expires, caveats=list(caveats), depth=depth, parent=statement_id(parent_bytes))
        data = g.encode()
        return Delegate(key=key, chain=self.chain + [(data, self.key.sign(data))])
