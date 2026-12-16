"""What gets signed, mirroring main/authority_message.c and authority.c.

  context  1-64 chars of [a-z0-9._:/@-]
  message  1-512 printable ASCII chars, no line breaks, no space at either
           end, no two spaces together

  hash = tagged_hash("authority/v0/message", len(context) || context || message)

The signature is BIP340 over that hash, by the owner key (on the device) or
the everyday key (on a computer) for that context.
"""

import re

from .secp import schnorr_verify, tagged_hash

CONTEXT_RE = re.compile(r'[a-z0-9._:/@-]{1,64}')
MESSAGE_MAX = 512


class MessageError(ValueError):
    pass


def context_valid(context: str) -> bool:
    return isinstance(context, str) and CONTEXT_RE.fullmatch(context) is not None


def message_valid(message: str) -> bool:
    return (isinstance(message, str) and 1 <= len(message) <= MESSAGE_MAX
            and all(0x20 <= ord(c) <= 0x7E for c in message)
            and message[0] != ' ' and message[-1] != ' ' and '  ' not in message)


def _bytes(*values) -> bool:
    return all(isinstance(v, (bytes, bytearray)) for v in values)


def check(context: str, message: str):
    if not context_valid(context):
        raise MessageError('invalid context')
    if not message_valid(message):
        raise MessageError('invalid message')


def message_hash(context: str, message: str) -> bytes:
    check(context, message)
    c = context.encode('ascii')
    return tagged_hash('authority/v0/message', bytes([len(c)]) + c + message.encode('ascii'))


def verify(pubkey: bytes, context: str, message: str, sig: bytes) -> bool:
    """True if sig is the key's signature on this message for this context."""
    if not _bytes(pubkey, sig):
        return False
    try:
        h = message_hash(context, message)
    except MessageError:
        return False
    return schnorr_verify(h, pubkey, sig)


def verify_replace(owner_pubkey: bytes, context: str, generation: int, everyday_pubkey: bytes, sig: bytes) -> bool:
    """True if the owner key says: the everyday key for this context is now
    everyday_pubkey, from generation g."""
    from .keys import replace_hash
    if not _bytes(owner_pubkey, everyday_pubkey, sig) or not context_valid(context):
        return False
    try:
        h = replace_hash(context, generation, everyday_pubkey)
    except ValueError:
        return False
    return schnorr_verify(h, owner_pubkey, sig)


def verify_owner(pubkey: bytes, hash_pubkey: bytes, msg_hash: bytes, sig: bytes, hash_sig: bytes) -> bool:
    """What a recognizer checks for any owner action: both signatures over
    the same hash.  The hash-based one never rests on the curve, so an owner
    action can't be forged even if secp256k1 falls before the recognizer
    stops trusting it."""
    from . import hashsig
    if not _bytes(pubkey, hash_pubkey, msg_hash, sig, hash_sig):
        return False
    return schnorr_verify(msg_hash, pubkey, sig) and hashsig.verify(hash_pubkey, msg_hash, hash_sig)


def verify_owner_message(pubkey: bytes, hash_pubkey: bytes, context: str, message: str, sig: bytes,
                         hash_sig: bytes) -> bool:
    try:
        h = message_hash(context, message)
    except MessageError:
        return False
    return verify_owner(pubkey, hash_pubkey, h, sig, hash_sig)


def verify_owner_replace(pubkey: bytes, hash_pubkey: bytes, context: str, generation: int, everyday_pubkey: bytes,
                         sig: bytes, hash_sig: bytes) -> bool:
    from .keys import replace_hash
    if not _bytes(everyday_pubkey) or not context_valid(context):
        return False
    try:
        h = replace_hash(context, generation, everyday_pubkey)
    except ValueError:
        return False
    return verify_owner(pubkey, hash_pubkey, h, sig, hash_sig)
