"""The device's screens for a message, computed exactly as
main/authority_pages.c does, so the host knows in advance what the device
will show, and whether it will refuse.

The device chooses every line break itself and never puts one next to a
space, so each space sits inside a line where it is visible and the lines
read back as exactly the message.  Text with no such break point within a
line's width (for example "a b a b a b ...") cannot be shown that way, and
the device refuses it.
"""

from typing import List, Optional, Tuple

from .font import ADVANCE, XDELTA

TEXT_WIDTH = 228
TEXT_LINES = 5
BODY_MAX = 100  # a page body is shorter than this
INF = float('inf')


def text_lines(s: str):
    x, lines = 0, 1
    for ch in s:
        if ch == '\n':
            lines, x = lines + 1, 0
            continue
        c = ord(ch)
        if not 0x20 <= c <= 0x7E:
            return INF
        if x + XDELTA[c - 0x20] > TEXT_WIDTH - 1:
            lines, x = lines + 1, 0
        x += ADVANCE[c - 0x20]
    return lines


def fits(body: str) -> bool:
    return len(body) < BODY_MAX and text_lines(body) <= TEXT_LINES


class _Overflow(Exception):
    pass


def _value_pages(title: str, head: str, value: str) -> List[Tuple[str, str]]:
    pages, pos, first = [], 0, True
    while True:
        body = f'{head}:' if first else f'{head} (cont.):'
        lines, start = text_lines(body), pos
        while pos < len(value) and lines < TEXT_LINES:
            n = 0
            while pos + n < len(value) and len(body) + 1 + (n + 1) < BODY_MAX and \
                    text_lines(value[pos:pos + n + 1]) == 1:
                n += 1
            if n == 0:
                break
            if pos + n < len(value):
                while n > 1 and (value[pos + n - 1] == ' ' or value[pos + n] == ' '):
                    n -= 1
                if value[pos + n - 1] == ' ' or value[pos + n] == ' ':
                    break
            body += '\n' + value[pos:pos + n]
            pos += n
            lines += 1
        if pos == start and pos < len(value):
            raise _Overflow
        if not fits(body):
            raise _Overflow
        pages.append((title, body))
        first = False
        if pos >= len(value):
            return pages


SHARE_KEY, SIGN, REPLACE, WATCHONLY, EVERYDAY, SIGNUP, CHAIN, CONTACT, SWAP = range(9)


def _wallet(wallet: int, title: str):
    return [(title, f'In wallet:\n#{wallet}')] if wallet else []


def _slot_lines(head: str, slots) -> str:
    return head + ''.join(('\n' if i % 5 == 0 else ' ') + str(x) for i, x in enumerate(slots))


def _signers(slots: int, threshold: int, signers, old=()) -> List[Tuple[str, str]]:
    """With more than one seed: "2 of 3 seeds sign:" and the slots, five to a line (emit_signers in
    main/authority_pages.c).  Then, if some sign with their old seed (also with one seed), a page that
    names those slots."""
    out = []
    if slots >= 2:
        out.append(('Signing', _slot_lines(f'{threshold} of {slots} seeds sign:', list(signers))))
    if old:
        old = sorted(old)
        s = 's' if len(old) > 1 else ''
        out.append(('Old Seed', _slot_lines(f'Signed with the\nold seed{s} of slot{s}:', old)))
    if not all(fits(b) for _, b in out):
        raise _Overflow
    return out


def _signers_ok(slots: int, threshold: int, signers, old=()) -> bool:
    signers, old = list(signers), set(old)
    if slots < 2:
        return old <= {1}
    return (slots <= 15 and 1 <= threshold <= slots and len(signers) == threshold
            and all(1 <= x <= slots for x in signers) and len(set(signers)) == len(signers)
            and old <= set(signers))


def pages(kind: int, wallet: int = 0, generation: int = 0, context: str = None, message: str = None,
          hash32: bytes = None, challenge: bytes = None, series: int = 0, length: int = 0, sequence: int = 0,
          address: str = None, slots: int = 1, threshold: int = 1, slot: int = 1,
          signers=(), old=()) -> Optional[List[Tuple[str, str]]]:
    """The pages the device shows for a request, or None if it would refuse
    to show them (main/authority_pages.c, walk()).  `address` None removes the contact address.  `slots` (n),
    `threshold` (m), `slot` and `signers` are the key set: with one seed they are left out and nothing changes.
    `old` are the signers (or, for SHARE_KEY, the slot) whose old seed is used."""
    ident = hash32[:4].hex() if hash32 else '00000000'
    old = tuple(old)
    if kind in (SIGN, REPLACE, CHAIN, CONTACT, SWAP) and not _signers_ok(slots, threshold, signers, old):
        return None
    if kind == SIGNUP and (old or not _signers_ok(slots, threshold, signers)):
        return None
    if kind in (SHARE_KEY, WATCHONLY) and slots > 1 and not 1 <= slot <= slots:
        return None
    if kind == SHARE_KEY and old and old != (slot,):
        return None
    if kind not in (SIGN, REPLACE, SIGNUP, CHAIN, CONTACT, SWAP, SHARE_KEY) and old:
        return None
    if kind == SWAP and not (slots >= 1 and 1 <= slot <= slots):
        return None
    try:
        sg = _signers(slots, threshold, signers, old) if kind != SHARE_KEY else []
        if kind == SHARE_KEY:
            if old:
                key_page = [('Share Key', f'Key of the old\nseed #{slot} of {slots}' if slots > 1
                             else 'Key of the old\nseed')]
            else:
                key_page = [('Share Key', f'Key of seed #{slot}\nof {slots}')] if slots > 1 else []
            out = _value_pages('Share Key', 'Share key for', context) + _wallet(wallet, 'Share Key') \
                + key_page + [('Confirm', 'Share this key?')]
        elif kind == SIGN:
            out = _value_pages('Sign', 'Sign for', context) + _wallet(wallet, 'Sign') \
                + _value_pages('Message', 'Message', message) + sg + [('Confirm', f'Sign this message?\nID {ident}')]
        elif kind == REPLACE:
            out = _value_pages('Replace Key', 'Replace for', context) + _wallet(wallet, 'Replace Key') \
                + [('Replace Key', f'New everyday key,\ngeneration:\n#{generation}'),
                   *sg, ('Confirm', f'Replace the key?\nID {ident}')]
        elif kind == SIGNUP:
            out = _value_pages('Sign Up', 'Create an account at', context) + _wallet(wallet, 'Sign Up') \
                + [('Sign Up', f'Everyday key\ngeneration #{generation}')] \
                + ([('Sign Up', f'Account keys:\n{slots} seeds,\n{threshold} needed')] if slots > 1 else []) \
                + _value_pages('Challenge', 'Challenge', challenge.hex() if challenge else '') \
                + sg + [('Confirm', f'Create the account?\nID {ident}')]
        elif kind == CHAIN:
            out = _value_pages('Sign-in Chain', 'Register a sign-in chain at', context) \
                + _wallet(wallet, 'Sign-in Chain') \
                + [('Sign-in Chain', f'Series #{series},\nlength {length},\neveryday key\ngeneration #{generation}'),
                   *sg, ('Confirm', f'Register the chain?\nID {ident}')]
        elif kind == CONTACT:
            out = _value_pages('Contact', 'Set contact address at' if address is not None
                               else 'Remove contact address at', context) + _wallet(wallet, 'Contact') \
                + (_value_pages('Contact', 'Address', address) if address is not None else []) \
                + [('Contact', f'Sequence #{sequence}'), *sg,
                   ('Confirm', f'{"Set the address" if address is not None else "Remove the address"}?\nID {ident}')]
        elif kind == SWAP:
            out = _value_pages('Replace Seed', f'Replace seed #{slot} at', context) + _wallet(wallet, 'Replace Seed') \
                + [('Replace Seed', f'Sequence #{sequence}'), *sg, ('Confirm', f'Replace the seed?\nID {ident}')]
        elif kind == WATCHONLY:
            out = [('Watch-only', f'Share the watch-only\nkey of seed #{slot}\nof {slots}, wallet\n#{wallet}?'
                    if slots > 1 else f'Share the watch-only\nkey of wallet\n#{wallet}?'),
                   ('Confirm', 'It can make your\naddresses but\ncannot sign.\nShare it?')]
        elif kind == EVERYDAY:
            out = [('Everyday Key', f'Give this computer\nthe everyday key of\nwallet #{wallet},\n'
                                    f'generation:\n#{generation}?'),
                   *([('Everyday Key', f'{slots} keys, one for\neach seed: all\nare needed to\nsign as you')]
                     if slots > 1 else []),
                   ('Confirm', 'It can sign as you\nuntil the key is\nreplaced.\nGive it?')]
        else:
            return None
    except _Overflow:
        return None
    return out if all(fits(b) and len(t) <= 20 for t, b in out) else None


def message_pages(context: str, wallet: int, message: str, hash32: bytes):
    return pages(SIGN, wallet=wallet, context=context, message=message, hash32=hash32)
