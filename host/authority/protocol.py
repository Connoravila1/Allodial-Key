"""The recognizer protocol, version 0: what both sides build and parse.  See docs/PROTOCOL.md.

Statements are messages by the message rules, signed (owner or everyday key)
as TH("authority/v0/message", len(context) || context || statement).  The
hash chain of section 6 uses the same tagged hash as the rest of the tree.
"""

import re

from .keys import INDEX_MAX
from .message import message_valid
from .secp import tagged_hash

VERSION = 'v0'
PATH = '/authority/v0/'
CHALLENGE_LEN = 16
CHALLENGE_TTL = 300             # seconds
CHAIN_SEED_TAG = 'authority/v0/chain/seed'
CHAIN_TAG = 'authority/v0/chain'
CHAIN_LENGTH_MAX = 100000       # this reference's bound (the spec sets none)
NO_CONTACT = 'none'
REQUESTS = ('signup', 'signin', 'replace', 'contact', 'chain', 'signin-chain')


class ProtocolError(ValueError):
    pass


# -- fields ------------------------------------------------------------------

def hex_field(value, length: int, what: str = 'value') -> bytes:
    """Strict lowercase hex of exactly `length` bytes."""
    if not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{%d}' % (2 * length), value) is None:
        raise ProtocolError(f'bad {what}')
    return bytes.fromhex(value)


def int_field(value, lo: int, hi: int, what: str = 'number') -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ProtocolError(f'bad {what}')
    return value


def address_valid(address) -> bool:
    """A contact address is one word of printable ASCII (no spaces)."""
    return (isinstance(address, str) and 1 <= len(address) <= 256
            and all(0x21 <= ord(c) <= 0x7E for c in address))


# -- statements ----------------------------------------------------------------

def _checked(statement: str) -> str:
    if not message_valid(statement):
        raise ProtocolError('statement is not a valid message')
    return statement


def signup_statement(everyday_pk: bytes, hash_owner_pk: bytes, generation: int, challenge: bytes) -> str:
    """The hash-based owner key is named in the statement so the curve
    signature binds it: otherwise whoever relays a sign-up could keep the
    curve signature and attach a hash key and signature of their own."""
    int_field(generation, 0, INDEX_MAX, 'generation')
    hex_field(everyday_pk.hex(), 32, 'everyday key')
    hex_field(hash_owner_pk.hex(), 32, 'hash owner key')
    hex_field(challenge.hex(), CHALLENGE_LEN, 'challenge')
    return _checked(f'sign up everyday {everyday_pk.hex()} hash {hash_owner_pk.hex()} generation {generation} '
                    f'challenge {challenge.hex()}')


def signin_statement(challenge: bytes) -> str:
    hex_field(challenge.hex(), CHALLENGE_LEN, 'challenge')
    return _checked(f'sign in challenge {challenge.hex()}')


def contact_statement(address: str, sequence: int) -> str:
    """address NO_CONTACT removes the contact."""
    if not address_valid(address):
        raise ProtocolError('bad address')
    int_field(sequence, 0, 2**63 - 1, 'sequence')
    return _checked(f'contact {address} sequence {sequence}')


def chain_statement(generation: int, series: int, anchor: bytes, length: int) -> str:
    int_field(generation, 0, INDEX_MAX, 'generation')
    int_field(series, 0, 2**63 - 1, 'series')
    int_field(length, 1, CHAIN_LENGTH_MAX, 'length')
    hex_field(anchor.hex(), 32, 'anchor')
    return _checked(f'chain generation {generation} series {series} anchor {anchor.hex()} length {length}')


# -- hash chain (section 6) ----------------------------------------------------

def chain_seed(everyday_seckey: bytes, series: int) -> bytes:
    """x_0, from the everyday private key for the context."""
    return tagged_hash(CHAIN_SEED_TAG, everyday_seckey + int_field(series, 0, 2**32 - 1, 'series').to_bytes(4, 'big'))


def chain_step(i: int, previous: bytes) -> bytes:
    """x_i from x_(i-1)."""
    return tagged_hash(CHAIN_TAG, i.to_bytes(4, 'big') + previous)


def chain_value(x0: bytes, i: int) -> bytes:
    """x_i."""
    x = x0
    for j in range(1, i + 1):
        x = chain_step(j, x)
    return x


def chain_anchor(x0: bytes, length: int) -> bytes:
    """x_n, what the recognizer stores."""
    return chain_value(x0, int_field(length, 1, CHAIN_LENGTH_MAX, 'length'))


def chain_accepts(current: bytes, position: int, value: bytes) -> bool:
    """True if value is x_(position-1) for the chain whose current value, at
    position, is `current`."""
    return position >= 1 and chain_step(position, value) == current
