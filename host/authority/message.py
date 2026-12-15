"""What the device signs, mirroring main/authority_message.c and authority.c.

  context  1-64 chars of [a-z0-9._:/@-]
  index    0 .. 2^31-1
  message  1-512 printable ASCII chars, no line breaks, no space at either
           end, no two spaces together

  hash = tagged_hash("authority/v0/message", len(context) || context || be32(index) || message)

The signature is BIP340 over that hash, with the key for (context, index).
"""

import re

from .secp import schnorr_verify, tagged_hash

CONTEXT_RE = re.compile(r'[a-z0-9._:/@-]{1,64}')
INDEX_MAX = 0x7FFFFFFF
MESSAGE_MAX = 512


class MessageError(ValueError):
    pass


def context_valid(context: str) -> bool:
    return isinstance(context, str) and CONTEXT_RE.fullmatch(context) is not None


def message_valid(message: str) -> bool:
    return (isinstance(message, str) and 1 <= len(message) <= MESSAGE_MAX
            and all(0x20 <= ord(c) <= 0x7E for c in message)
            and message[0] != ' ' and message[-1] != ' ' and '  ' not in message)


def check(context: str, index: int, message: str):
    if not context_valid(context):
        raise MessageError('invalid context')
    if not (isinstance(index, int) and 0 <= index <= INDEX_MAX):
        raise MessageError('invalid index')
    if not message_valid(message):
        raise MessageError('invalid message')


def message_hash(context: str, index: int, message: str) -> bytes:
    check(context, index, message)
    c = context.encode('ascii')
    return tagged_hash('authority/v0/message', bytes([len(c)]) + c + index.to_bytes(4, 'big') + message.encode('ascii'))


def verify(pubkey: bytes, context: str, index: int, message: str, sig: bytes) -> bool:
    """True if sig is the key's signature on this message for this context and index."""
    try:
        h = message_hash(context, index, message)
    except MessageError:
        return False
    return schnorr_verify(h, pubkey, sig)
